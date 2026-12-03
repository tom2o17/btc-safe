//! Encryption at rest for the wallet's key material: `owners.xpub`, `wallets.descriptor_ext`,
//! `wallets.descriptor_int`, `wallets.bdk_changeset`, `proposals.psbt` (it carries the BIP-174
//! global xpubs) and `ledger_policies.keys`. A Postgres dump or backup alone then reveals no
//! xpub or descriptor (SECURITY.md, "xpubs and descriptors are secrets").
//!
//! AES-256-GCM (ring) under a 32-byte key from `BTC_SAFE_DATA_KEY` that is never stored in the
//! database. Every value gets a fresh random 96-bit nonce, stored in front of the ciphertext, and
//! is bound to its table, column and row as associated data, so a ciphertext copied to another
//! row or column fails to open. Sealed values carry a version marker (`enc1`), which is how
//! [`seal_existing`] tells them from plaintext and never encrypts twice:
//!
//! - text: `enc1:` + base64(nonce ‖ ciphertext ‖ tag)
//! - bytea: the bytes `enc1:` + nonce ‖ ciphertext ‖ tag (a PSBT starts with `psbt\xff`)
//! - jsonb: `{"enc1": base64(nonce ‖ ciphertext ‖ tag)}`
//!
//! The key is process-wide ([`install`]). With a key installed, reads accept only sealed values;
//! without one (local development) they accept only plaintext. Either way a mismatch is an error,
//! never a silent fallback. [`prepare`] runs after the migrations in `connect`: with a key it
//! checks the key against a sealed canary row and seals any rows still in plaintext; without one
//! it refuses a database that already holds sealed data.

use std::sync::OnceLock;

use bitcoin::base64::engine::general_purpose::STANDARD as B64;
use bitcoin::base64::Engine as _;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::Value;
use sqlx::postgres::PgPool;
use sqlx::Row;
use uuid::Uuid;

use crate::{Result, StoreError};

const TAG: &str = "enc1";
const TEXT_PREFIX: &str = "enc1:";
const BYTES_PREFIX: &[u8] = b"enc1:";
const CANARY: &str = "btc-safe data key canary";

/// The data key. Its bytes are never printed or stored.
pub struct DataKey(LessSafeKey);

impl std::fmt::Debug for DataKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DataKey(..)")
    }
}

fn err(msg: impl Into<String>) -> StoreError {
    StoreError::Sealed(msg.into())
}

impl DataKey {
    pub fn from_bytes(b: &[u8; 32]) -> Self {
        DataKey(LessSafeKey::new(UnboundKey::new(&AES_256_GCM, b).expect("32-byte AES-256 key")))
    }

    /// `BTC_SAFE_DATA_KEY`: 32 bytes, standard base64 (`openssl rand -base64 32`).
    pub fn from_base64(s: &str) -> Result<Self> {
        let b = B64.decode(s.trim()).map_err(|_| err("BTC_SAFE_DATA_KEY must be base64"))?;
        let b: [u8; 32] = b.try_into().map_err(|_| err("BTC_SAFE_DATA_KEY must decode to exactly 32 bytes"))?;
        Ok(DataKey::from_bytes(&b))
    }

    fn seal(&self, aad: &str, plain: &[u8]) -> Result<Vec<u8>> {
        let mut nonce = [0u8; NONCE_LEN];
        SystemRandom::new().fill(&mut nonce).map_err(|_| err("no randomness for a nonce"))?;
        let mut buf = plain.to_vec();
        self.0
            .seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(aad.as_bytes()), &mut buf)
            .map_err(|_| err("seal failed"))?;
        let mut out = nonce.to_vec();
        out.extend_from_slice(&buf);
        Ok(out)
    }

    fn open(&self, aad: &str, sealed: &[u8]) -> Result<Vec<u8>> {
        if sealed.len() < NONCE_LEN + AES_256_GCM.tag_len() {
            return Err(err(format!("{aad}: sealed value too short")));
        }
        let (nonce, ct) = sealed.split_at(NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| err("bad nonce"))?;
        let mut buf = ct.to_vec();
        let plain = self
            .0
            .open_in_place(nonce, Aad::from(aad.as_bytes()), &mut buf)
            .map_err(|_| err(format!("{aad}: can't decrypt (wrong BTC_SAFE_DATA_KEY, or the value was moved or altered)")))?;
        Ok(plain.to_vec())
    }

    pub fn seal_text(&self, aad: &str, plain: &str) -> Result<String> {
        Ok(format!("{TEXT_PREFIX}{}", B64.encode(self.seal(aad, plain.as_bytes())?)))
    }

    pub fn open_text(&self, aad: &str, stored: &str) -> Result<String> {
        let b = stored.strip_prefix(TEXT_PREFIX).ok_or_else(|| err(format!("{aad}: expected a sealed value, found plaintext")))?;
        let b = B64.decode(b).map_err(|_| err(format!("{aad}: sealed value isn't base64")))?;
        String::from_utf8(self.open(aad, &b)?).map_err(|_| err(format!("{aad}: not utf-8")))
    }

    pub fn seal_bytes(&self, aad: &str, plain: &[u8]) -> Result<Vec<u8>> {
        let mut out = BYTES_PREFIX.to_vec();
        out.extend(self.seal(aad, plain)?);
        Ok(out)
    }

    pub fn open_bytes(&self, aad: &str, stored: &[u8]) -> Result<Vec<u8>> {
        let b = stored.strip_prefix(BYTES_PREFIX).ok_or_else(|| err(format!("{aad}: expected a sealed value, found plaintext")))?;
        self.open(aad, b)
    }

    pub fn seal_json(&self, aad: &str, plain: &Value) -> Result<Value> {
        let s = serde_json::to_vec(plain).map_err(|e| err(e.to_string()))?;
        Ok(serde_json::json!({ TAG: B64.encode(self.seal(aad, &s)?) }))
    }

    pub fn open_json(&self, aad: &str, stored: &Value) -> Result<Value> {
        let b = sealed_json_payload(stored).ok_or_else(|| err(format!("{aad}: expected a sealed value, found plaintext")))?;
        let b = B64.decode(b).map_err(|_| err(format!("{aad}: sealed value isn't base64")))?;
        serde_json::from_slice(&self.open(aad, &b)?).map_err(|e| err(e.to_string()))
    }
}

fn sealed_json_payload(v: &Value) -> Option<&str> {
    match v.as_object() {
        Some(m) if m.len() == 1 => m.get(TAG)?.as_str(),
        _ => None,
    }
}

pub fn is_sealed_text(s: &str) -> bool {
    s.starts_with(TEXT_PREFIX)
}

pub fn is_sealed_bytes(b: &[u8]) -> bool {
    b.starts_with(BYTES_PREFIX)
}

pub fn is_sealed_json(v: &Value) -> bool {
    sealed_json_payload(v).is_some()
}

// ------------------------------------------------------------------ associated data per column

pub fn aad_owner_xpub(owner: Uuid) -> String {
    format!("btc-safe/owners.xpub/{owner}")
}

pub fn aad_descriptor(wallet: Uuid, internal: bool) -> String {
    format!("btc-safe/wallets.descriptor_{}/{wallet}", if internal { "int" } else { "ext" })
}

pub fn aad_changeset(wallet: Uuid) -> String {
    format!("btc-safe/wallets.bdk_changeset/{wallet}")
}

/// Bound to the wallet and the proposal id, so a sealed PSBT copied to another proposal, in this
/// wallet or another, doesn't open. `insert_proposal` reserves the id before sealing.
pub fn aad_psbt(wallet: Uuid, proposal: i64) -> String {
    format!("btc-safe/proposals.psbt/{wallet}/{proposal}")
}

pub fn aad_ledger_keys(wallet: Uuid, owner: Uuid) -> String {
    format!("btc-safe/ledger_policies.keys/{wallet}/{owner}")
}

const AAD_CANARY: &str = "btc-safe/data_key_canary";

// ------------------------------------------------------------------ the process key

static KEY: OnceLock<DataKey> = OnceLock::new();

/// Install the process-wide data key. Call once, before `connect`. Installing a second,
/// different key is refused (a process never mixes keys).
pub fn install(key: DataKey) -> Result<()> {
    let probe = key.seal_text(AAD_CANARY, CANARY)?;
    let installed = KEY.get_or_init(|| key);
    match installed.open_text(AAD_CANARY, &probe) {
        Ok(_) => Ok(()),
        Err(_) => Err(err("a different data key is already installed in this process")),
    }
}

pub fn key() -> Option<&'static DataKey> {
    KEY.get()
}

// Row codecs used by lib.rs: seal on write when a key is installed, and on read accept exactly
// the form that matches (sealed with a key, plaintext without).

pub(crate) fn write_text(aad: &str, plain: &str) -> Result<String> {
    match key() {
        Some(k) => k.seal_text(aad, plain),
        None => Ok(plain.to_string()),
    }
}

pub(crate) fn read_text(aad: &str, stored: String) -> Result<String> {
    match key() {
        Some(k) => k.open_text(aad, &stored),
        None if is_sealed_text(&stored) => Err(no_key()),
        None => Ok(stored),
    }
}

pub(crate) fn write_bytes(aad: &str, plain: Vec<u8>) -> Result<Vec<u8>> {
    match key() {
        Some(k) => k.seal_bytes(aad, &plain),
        None => Ok(plain),
    }
}

pub(crate) fn read_bytes(aad: &str, stored: Vec<u8>) -> Result<Vec<u8>> {
    match key() {
        Some(k) => k.open_bytes(aad, &stored),
        None if is_sealed_bytes(&stored) => Err(no_key()),
        None => Ok(stored),
    }
}

pub(crate) fn write_json(aad: &str, plain: &Value) -> Result<Value> {
    match key() {
        Some(k) => k.seal_json(aad, plain),
        None => Ok(plain.clone()),
    }
}

pub(crate) fn read_json(aad: &str, stored: Value) -> Result<Value> {
    match key() {
        Some(k) => k.open_json(aad, &stored),
        None if is_sealed_json(&stored) => Err(no_key()),
        None => Ok(stored),
    }
}

fn no_key() -> StoreError {
    err("the database holds encrypted data but no BTC_SAFE_DATA_KEY is set")
}

// ------------------------------------------------------------------ startup: check key, seal rows

/// Run after migrations. With the process key: check it against the canary (creating the canary
/// on first use), seal every row still in plaintext, and refuse to start if any is left. Without
/// a key: refuse a database that already holds sealed data, so it is never half-read as plaintext.
pub async fn prepare(pool: &PgPool) -> Result<()> {
    match key() {
        Some(k) => {
            check_key(pool, k).await?;
            seal_existing(pool, k).await?;
            match plaintext_left(pool).await? {
                0 => Ok(()),
                n => Err(err(format!("{n} values are still unencrypted after sealing; stop any older server that writes them and restart"))),
            }
        }
        None => {
            let canary = sqlx::query("SELECT 1 FROM data_key_canary").fetch_optional(pool).await?.is_some();
            if canary || sample_sealed_owner(pool).await?.is_some() {
                Err(no_key())
            } else {
                Ok(())
            }
        }
    }
}

/// Some sealed owner xpub, to check a key against when there is no canary (e.g. a restore that
/// left the canary table out).
async fn sample_sealed_owner(pool: &PgPool) -> Result<Option<(Uuid, String)>> {
    let r = sqlx::query("SELECT id, xpub FROM owners WHERE xpub LIKE 'enc1:%' LIMIT 1").fetch_optional(pool).await?;
    r.map(|r| Ok((r.try_get("id")?, r.try_get("xpub")?))).transpose()
}

/// Key-material values still in plaintext.
pub async fn plaintext_left(pool: &PgPool) -> Result<i64> {
    let r = sqlx::query(
        "SELECT (SELECT count(*) FROM owners WHERE xpub NOT LIKE 'enc1:%') \
              + (SELECT count(*) FROM wallets WHERE descriptor_ext NOT LIKE 'enc1:%' OR descriptor_int NOT LIKE 'enc1:%') \
              + (SELECT count(*) FROM wallets WHERE bdk_changeset IS NOT NULL AND NOT (bdk_changeset ? 'enc1')) \
              + (SELECT count(*) FROM proposals WHERE substring(psbt FROM 1 FOR 5) <> 'enc1:'::bytea) \
              + (SELECT count(*) FROM ledger_policies WHERE NOT (keys ? 'enc1')) AS n",
    )
    .fetch_one(pool)
    .await?;
    Ok(r.try_get("n")?)
}

/// Fail unless `key` opens the canary. Writes the canary if there is none yet, but only after
/// checking the key against existing sealed data, so a wrong key can't become the canary.
pub async fn check_key(pool: &PgPool, key: &DataKey) -> Result<()> {
    let wrong = || err("BTC_SAFE_DATA_KEY is not the key this database was encrypted with");
    let canary = sqlx::query("SELECT 1 FROM data_key_canary").fetch_optional(pool).await?.is_some();
    if !canary {
        if let Some((id, xpub)) = sample_sealed_owner(pool).await? {
            key.open_text(&aad_owner_xpub(id), &xpub).map_err(|_| wrong())?;
        }
    }
    let sealed = key.seal_text(AAD_CANARY, CANARY)?;
    sqlx::query("INSERT INTO data_key_canary (id, sealed) VALUES (1, $1) ON CONFLICT (id) DO NOTHING").bind(&sealed).execute(pool).await?;
    let stored: String = sqlx::query("SELECT sealed FROM data_key_canary WHERE id = 1").fetch_one(pool).await?.try_get("sealed")?;
    match key.open_text(AAD_CANARY, &stored) {
        Ok(s) if s == CANARY => Ok(()),
        _ => Err(wrong()),
    }
}

/// How many values [`seal_existing`] encrypted, per column.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Sealed {
    pub owner_xpubs: u64,
    pub descriptors: u64,
    pub changesets: u64,
    pub psbts: u64,
    pub ledger_keys: u64,
}

/// Encrypt every value still in plaintext. Idempotent: sealed values are recognised by their
/// `enc1` marker and skipped, and each update only applies if the row still holds the plaintext
/// it read (compare-and-swap), so two servers starting at once can't encrypt a value twice.
pub async fn seal_existing(pool: &PgPool, key: &DataKey) -> Result<Sealed> {
    let mut n = Sealed::default();

    for r in sqlx::query("SELECT id, xpub FROM owners WHERE xpub NOT LIKE 'enc1:%'").fetch_all(pool).await? {
        let (id, xpub): (Uuid, String) = (r.try_get("id")?, r.try_get("xpub")?);
        let res = sqlx::query("UPDATE owners SET xpub = $2 WHERE id = $1 AND xpub = $3")
            .bind(id)
            .bind(key.seal_text(&aad_owner_xpub(id), &xpub)?)
            .bind(&xpub)
            .execute(pool)
            .await?;
        n.owner_xpubs += res.rows_affected();
    }

    for (col, internal) in [("descriptor_ext", false), ("descriptor_int", true)] {
        let select = format!("SELECT id, {col} AS d FROM wallets WHERE {col} NOT LIKE 'enc1:%'");
        let update = format!("UPDATE wallets SET {col} = $2 WHERE id = $1 AND {col} = $3");
        for r in sqlx::query(sqlx::AssertSqlSafe(select)).fetch_all(pool).await? {
            let (id, d): (Uuid, String) = (r.try_get("id")?, r.try_get("d")?);
            let res = sqlx::query(sqlx::AssertSqlSafe(update.clone()))
                .bind(id)
                .bind(key.seal_text(&aad_descriptor(id, internal), &d)?)
                .bind(&d)
                .execute(pool)
                .await?;
            n.descriptors += res.rows_affected();
        }
    }

    for r in sqlx::query("SELECT id, bdk_changeset FROM wallets WHERE bdk_changeset IS NOT NULL AND NOT (bdk_changeset ? 'enc1')").fetch_all(pool).await? {
        let (id, cs): (Uuid, Value) = (r.try_get("id")?, r.try_get("bdk_changeset")?);
        if is_sealed_json(&cs) {
            continue;
        }
        let res = sqlx::query("UPDATE wallets SET bdk_changeset = $2 WHERE id = $1 AND bdk_changeset = $3")
            .bind(id)
            .bind(key.seal_json(&aad_changeset(id), &cs)?)
            .bind(&cs)
            .execute(pool)
            .await?;
        n.changesets += res.rows_affected();
    }

    for r in sqlx::query("SELECT id, wallet_id, psbt FROM proposals WHERE substring(psbt FROM 1 FOR 5) <> 'enc1:'::bytea").fetch_all(pool).await? {
        let (id, wallet, psbt): (i64, Uuid, Vec<u8>) = (r.try_get("id")?, r.try_get("wallet_id")?, r.try_get("psbt")?);
        let res = sqlx::query("UPDATE proposals SET psbt = $2 WHERE id = $1 AND psbt = $3")
            .bind(id)
            .bind(key.seal_bytes(&aad_psbt(wallet, id), &psbt)?)
            .bind(&psbt)
            .execute(pool)
            .await?;
        n.psbts += res.rows_affected();
    }

    for r in sqlx::query("SELECT wallet_id, owner_id, keys FROM ledger_policies WHERE NOT (keys ? 'enc1')").fetch_all(pool).await? {
        let (wallet, owner, keys): (Uuid, Uuid, Value) = (r.try_get("wallet_id")?, r.try_get("owner_id")?, r.try_get("keys")?);
        if is_sealed_json(&keys) {
            continue;
        }
        let res = sqlx::query("UPDATE ledger_policies SET keys = $3 WHERE wallet_id = $1 AND owner_id = $2 AND keys = $4")
            .bind(wallet)
            .bind(owner)
            .bind(key.seal_json(&aad_ledger_keys(wallet, owner), &keys)?)
            .bind(&keys)
            .execute(pool)
            .await?;
        n.ledger_keys += res.rows_affected();
    }

    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn k(b: u8) -> DataKey {
        DataKey::from_bytes(&[b; 32])
    }

    #[test]
    fn round_trips_and_marks_every_form() {
        let key = k(1);
        let t = key.seal_text("a", "tpubXYZ").unwrap();
        assert!(is_sealed_text(&t) && !t.contains("tpubXYZ"));
        assert_eq!(key.open_text("a", &t).unwrap(), "tpubXYZ");
        let b = key.seal_bytes("a", b"psbt\xff\x01").unwrap();
        assert!(is_sealed_bytes(&b));
        assert_eq!(key.open_bytes("a", &b).unwrap(), b"psbt\xff\x01");
        let j = serde_json::json!({ "descriptor": "wsh(...)", "n": [1, 2] });
        let s = key.seal_json("a", &j).unwrap();
        assert!(is_sealed_json(&s) && !s.to_string().contains("wsh"));
        assert_eq!(key.open_json("a", &s).unwrap(), j);
        assert!(!is_sealed_json(&j) && !is_sealed_json(&serde_json::json!(["[fp/48h]tpub"])));
    }

    #[test]
    fn fresh_nonce_per_value() {
        let key = k(1);
        assert_ne!(key.seal_text("a", "same").unwrap(), key.seal_text("a", "same").unwrap());
    }

    #[test]
    fn wrong_key_moved_value_and_tampering_all_fail() {
        let (key, other) = (k(1), k(2));
        let t = key.seal_text("owners.xpub/1", "tpubXYZ").unwrap();
        assert!(matches!(other.open_text("owners.xpub/1", &t), Err(StoreError::Sealed(_))), "wrong key");
        assert!(key.open_text("owners.xpub/2", &t).is_err(), "copied to another row");
        let mut raw = B64.decode(&t[TEXT_PREFIX.len()..]).unwrap();
        raw[NONCE_LEN] ^= 1;
        assert!(key.open_text("owners.xpub/1", &format!("{TEXT_PREFIX}{}", B64.encode(raw))).is_err(), "tampered");
        assert!(key.open_text("owners.xpub/1", "tpubXYZ").is_err(), "plaintext is refused when a key is set");
        assert!(key.open_bytes("p", b"enc1:short").is_err());
        let w = Uuid::from_u128(1);
        let b = key.seal_bytes(&aad_psbt(w, 1), b"psbt\xff").unwrap();
        assert!(key.open_bytes(&aad_psbt(w, 2), &b).is_err(), "PSBT moved to another proposal in the same wallet");
    }

    #[test]
    fn key_parsing() {
        assert!(DataKey::from_base64(&B64.encode([7u8; 32])).is_ok());
        assert!(DataKey::from_base64(&B64.encode([7u8; 31])).is_err());
        assert!(DataKey::from_base64("not base64!").is_err());
        assert_eq!(format!("{:?}", k(9)), "DataKey(..)");
    }
}
