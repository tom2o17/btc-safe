//! Runs against a real Postgres: $BTC_SAFE_TEST_DATABASE_URL, else the local socket DB btc_safe_test as $USER.

use std::collections::BTreeMap;
use std::str::FromStr;

use bitcoin::absolute::LockTime;
use bitcoin::hashes::Hash;
use bitcoin::transaction::Version;
use bitcoin::{Address, Amount, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
use btc_safe_core::policy::{OwnerKey, WalletPolicy};
use btc_safe_core::state::Status;
use btc_safe_core::validate::{self, ChangeSpec, InputSpec, ProposalSpec};
use btc_safe_core::Keychain;
use btc_safe_store::{self as store, NewProposal, OrderingMode, StatusUpdate, StoreError};

/// `connect` seals any plaintext it finds, so it must not run while
/// `seal_existing_encrypts_plaintext_rows_once` holds rows in plaintext on purpose.
static PLAINTEXT_WINDOW: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn plaintext_window() -> tokio::sync::MutexGuard<'static, ()> {
    PLAINTEXT_WINDOW.lock().await
}

async fn pool() -> store::sqlx::PgPool {
    let _window = plaintext_window().await;
    let url = std::env::var("BTC_SAFE_TEST_DATABASE_URL").unwrap_or_else(|_| {
        format!("postgres:///btc_safe_test?host=/tmp&user={}", std::env::var("USER").unwrap_or_else(|_| "postgres".into()))
    });
    btc_safe_store::seal::install(btc_safe_store::seal::DataKey::from_bytes(&btc_safe_testkit::DATA_KEY)).unwrap();
    store::connect(&url).await.unwrap()
}

fn policy() -> WalletPolicy {
    let owners = btc_safe_testkit::three_owners();
    WalletPolicy::new(
        Network::Signet,
        2,
        owners.iter().map(|o| OwnerKey { name: o.name.clone(), fingerprint: o.fingerprint, path: o.path.clone(), xpub: o.xpub }).collect(),
    )
    .unwrap()
}

/// A funding tx with a random txid (tests share the DB) and a spend of its outputs.
fn spend(p: &WalletPolicy, fund_vouts: &[u32], pay: u64, salt: u64) -> (ProposalSpec, BTreeMap<Txid, Transaction>) {
    let funding = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint { txid: Txid::from_byte_array(*uuid::Uuid::new_v4().as_bytes().repeat(2).first_chunk::<32>().unwrap()), vout: 0 },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: (0..3).map(|i| TxOut { value: Amount::from_sat(100_000), script_pubkey: p.derive(Keychain::External, i).unwrap().script_pubkey }).collect(),
    };
    let txid = funding.compute_txid();
    let total = 100_000 * fund_vouts.len() as u64;
    let rcpt = Address::from_str("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx").unwrap().assume_checked().script_pubkey();
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::from_consensus(salt as u32 % 400_000),
        input: fund_vouts.iter().map(|v| TxIn { previous_output: OutPoint { txid, vout: *v }, script_sig: ScriptBuf::new(), sequence: Sequence::ENABLE_RBF_NO_LOCKTIME, witness: Witness::new() }).collect(),
        output: vec![
            TxOut { value: Amount::from_sat(pay), script_pubkey: rcpt },
            TxOut { value: Amount::from_sat(total - pay - 1000), script_pubkey: p.derive(Keychain::Internal, 0).unwrap().script_pubkey },
        ],
    };
    let spec = ProposalSpec {
        unsigned_tx: tx,
        inputs: fund_vouts.iter().map(|v| InputSpec { outpoint: OutPoint { txid, vout: *v }, amount: Amount::from_sat(100_000), keychain: Keychain::External, index: *v }).collect(),
        change: vec![ChangeSpec { vout: 1, index: 0 }],
    };
    (spec, BTreeMap::from([(txid, funding)]))
}

fn respend(base: &ProposalSpec, prev: &BTreeMap<Txid, Transaction>, p: &WalletPolicy, pay: u64) -> ProposalSpec {
    let mut s = base.clone();
    s.unsigned_tx.output[0].value = Amount::from_sat(pay);
    let total: u64 = s.inputs.iter().map(|i| i.amount.to_sat()).sum();
    s.unsigned_tx.output[1].value = Amount::from_sat(total - pay - 1000);
    let _ = (prev, p);
    s
}

async fn insert(conn: &mut store::sqlx::PgConnection, w: uuid::Uuid, p: &WalletPolicy, spec: &ProposalSpec, prev: &BTreeMap<Txid, Transaction>, replaces: Option<i64>, predecessor: Option<i64>) -> Result<i64, StoreError> {
    let psbt = validate::build_canonical_psbt(p, spec, prev).unwrap();
    let summary = validate::check_spec(p, spec).unwrap();
    store::insert_proposal(conn, NewProposal { wallet_id: w, created_by: "test", spec, psbt: &psbt, summary: &summary, fee_override: false, replaces, predecessor }).await
}

#[tokio::test]
async fn wallet_roundtrip_and_indices() {
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let p = policy();
    let id = store::insert_wallet(&mut c, "T", &p, OrderingMode::Parallel).await.unwrap();
    let w = store::get_wallet(&mut c, id).await.unwrap();
    assert_eq!(w.policy().unwrap(), p);
    assert_eq!(store::alloc_index(&mut c, id, Keychain::External).await.unwrap(), 0);
    assert_eq!(store::alloc_index(&mut c, id, Keychain::External).await.unwrap(), 1);
    assert_eq!(store::alloc_index(&mut c, id, Keychain::Internal).await.unwrap(), 0);

    // Tampered row: the policy no longer reproduces the stored descriptor.
    store::sqlx::query("UPDATE wallets SET threshold = 3 WHERE id = $1").bind(id).execute(&mut *c).await.unwrap();
    assert!(matches!(store::get_wallet(&mut c, id).await.unwrap().policy(), Err(StoreError::Corrupt(_))));
}

#[tokio::test]
async fn reservation_conflicts_enforced_by_db() {
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let p = policy();
    let w = store::insert_wallet(&mut c, "R", &p, OrderingMode::Parallel).await.unwrap();
    let (a, prev) = spend(&p, &[0, 1], 50_000, 1);
    let ida = insert(&mut c, w, &p, &a, &prev, None, None).await.unwrap();
    assert_eq!(store::reserved_outpoints(&mut c, w, None).await.unwrap().len(), 2);

    // A different proposal sharing input 1 → refused by the exclusion constraint.
    let mut b = respend(&a, &prev, &p, 40_000);
    b.unsigned_tx.input.truncate(1);
    b.unsigned_tx.input[0].previous_output.vout = 1;
    b.inputs = vec![a.inputs[1].clone()];
    b.unsigned_tx.output[1].value = Amount::from_sat(100_000 - 40_000 - 1000);
    let mut tx = pool.begin().await.unwrap();
    assert!(matches!(insert(&mut tx, w, &p, &b, &prev, None, None).await, Err(StoreError::ReservationConflict)));
    tx.rollback().await.unwrap();

    // The same coins as an explicit replacement of A → allowed (same group).
    let r = respend(&a, &prev, &p, 45_000);
    let idr = insert(&mut c, w, &p, &r, &prev, Some(ida), None).await.unwrap();
    let sib = store::group_siblings(&mut c, idr).await.unwrap();
    assert_eq!(sib.iter().map(|s| s.id).collect::<Vec<_>>(), vec![ida]);
    assert_eq!(store::reserved_outpoints(&mut c, w, Some(sib[0].group_id.unwrap())).await.unwrap().len(), 0);

    // Deleting both releases the coins.
    store::set_status(&mut c, ida, Status::Pending, Status::Deleted, StatusUpdate::default()).await.unwrap();
    store::set_status(&mut c, idr, Status::Pending, Status::Deleted, StatusUpdate::default()).await.unwrap();
    assert!(store::reserved_outpoints(&mut c, w, None).await.unwrap().is_empty());
    insert(&mut c, w, &p, &b, &prev, None, None).await.unwrap();

    // CAS: stale expected status is refused.
    assert!(matches!(store::set_status(&mut c, ida, Status::Pending, Status::Deleted, StatusUpdate::default()).await, Err(StoreError::StaleStatus { .. })));
    // Re-activating a deleted proposal whose coin is now held by another group is refused.
    let mut tx = pool.begin().await.unwrap();
    assert!(matches!(store::set_status(&mut tx, ida, Status::Deleted, Status::Pending, StatusUpdate::default()).await, Err(StoreError::ReservationConflict)));
    tx.rollback().await.unwrap();

    // Spec round-trips through the DB.
    let row = store::get_proposal(&mut c, ida).await.unwrap();
    assert_eq!(row.spec().unwrap(), a);
    assert_eq!(row.change_output().unwrap().2, 0);
}

#[tokio::test]
async fn strict_order_descendants_and_tail() {
    let pool = pool().await;
    let mut c = pool.acquire().await.unwrap();
    let p = policy();
    let w = store::insert_wallet(&mut c, "S", &p, OrderingMode::Strict).await.unwrap();
    let (a, prev) = spend(&p, &[0], 10_000, 2);
    let (b, prev_b) = spend(&p, &[1], 10_000, 3);
    let (d, prev_d) = spend(&p, &[2], 10_000, 4);
    let ia = insert(&mut c, w, &p, &a, &prev, None, None).await.unwrap();
    let ib = insert(&mut c, w, &p, &b, &prev_b, None, Some(ia)).await.unwrap();
    let id = insert(&mut c, w, &p, &d, &prev_d, None, Some(ib)).await.unwrap();
    assert_eq!(store::queue_tail(&mut c, w).await.unwrap().unwrap().id, id);
    assert_eq!(store::active_descendants(&mut c, ia).await.unwrap(), vec![ib, id]);
    store::set_status(&mut c, id, Status::Pending, Status::Deleted, StatusUpdate::default()).await.unwrap();
    assert_eq!(store::active_descendants(&mut c, ia).await.unwrap(), vec![ib]);
    assert_eq!(store::queue_tail(&mut c, w).await.unwrap().unwrap().id, ib);
}

// ------------------------------------------------------------------ encryption at rest

/// Raw (as stored) key-material columns of one wallet.
async fn raw_cols(c: &mut store::sqlx::PgConnection, w: uuid::Uuid, pid: i64) -> (String, String, serde_json::Value, Vec<String>, Vec<u8>, serde_json::Value) {
    use store::sqlx::Row;
    let r = store::sqlx::query("SELECT descriptor_ext, descriptor_int, bdk_changeset FROM wallets WHERE id = $1").bind(w).fetch_one(&mut *c).await.unwrap();
    let xs = store::sqlx::query("SELECT xpub FROM owners WHERE wallet_id = $1 ORDER BY position").bind(w).fetch_all(&mut *c).await.unwrap();
    let psbt: Vec<u8> = store::sqlx::query("SELECT psbt FROM proposals WHERE id = $1").bind(pid).fetch_one(&mut *c).await.unwrap().get("psbt");
    let keys: serde_json::Value = store::sqlx::query("SELECT keys FROM ledger_policies WHERE wallet_id = $1").bind(w).fetch_one(&mut *c).await.unwrap().get("keys");
    (r.get("descriptor_ext"), r.get("descriptor_int"), r.get("bdk_changeset"), xs.iter().map(|x| x.get("xpub")).collect(), psbt, keys)
}

/// A wallet written before encryption existed: every key-material column in plaintext.
/// `seal_existing` encrypts each value once, reads give back exactly the old values, and a
/// second run changes nothing (no double encryption).
#[tokio::test]
async fn seal_existing_encrypts_plaintext_rows_once() {
    use store::seal::{self, DataKey};
    let pool = pool().await;
    let key = DataKey::from_bytes(&btc_safe_testkit::DATA_KEY);
    let mut c = pool.acquire().await.unwrap();
    let p = policy();
    let w = store::insert_wallet(&mut c, "Legacy", &p, OrderingMode::Parallel).await.unwrap();
    let (spec, prev) = spend(&p, &[0], 10_000, 77);
    let pid = insert(&mut c, w, &p, &spec, &prev, None, None).await.unwrap();
    let cs = serde_json::json!({ "descriptor": p.descriptor_string(Keychain::External).unwrap(), "network": "signet" });
    store::save_changeset(&mut c, w, &cs, 100).await.unwrap();
    let lp = btc_safe_core::ledger::LedgerPolicy::for_wallet("Legacy", &p);
    let before = store::get_wallet(&mut c, w).await.unwrap();
    store::upsert_ledger_policy(&mut c, w, before.owners[0].id, &lp, &lp.id(), &[9; 32]).await.unwrap();
    let psbt_before = store::get_proposal(&mut c, pid).await.unwrap().psbt;

    // Everything above was sealed on write. Turn it back into a pre-encryption row.
    let window = plaintext_window().await;
    let sealed = raw_cols(&mut c, w, pid).await;
    assert!(seal::is_sealed_text(&sealed.0) && seal::is_sealed_text(&sealed.1) && seal::is_sealed_json(&sealed.2));
    assert!(sealed.3.iter().all(|x| seal::is_sealed_text(x)) && seal::is_sealed_bytes(&sealed.4) && seal::is_sealed_json(&sealed.5));
    store::sqlx::query("UPDATE wallets SET descriptor_ext = $2, descriptor_int = $3, bdk_changeset = $4 WHERE id = $1")
        .bind(w)
        .bind(&before.descriptor_ext)
        .bind(&before.descriptor_int)
        .bind(&cs)
        .execute(&mut *c)
        .await
        .unwrap();
    for o in &before.owners {
        store::sqlx::query("UPDATE owners SET xpub = $2 WHERE id = $1").bind(o.id).bind(&o.xpub).execute(&mut *c).await.unwrap();
    }
    store::sqlx::query("UPDATE proposals SET psbt = $2 WHERE id = $1").bind(pid).bind(&psbt_before).execute(&mut *c).await.unwrap();
    store::sqlx::query("UPDATE ledger_policies SET keys = $2 WHERE wallet_id = $1").bind(w).bind(serde_json::to_value(&lp.keys).unwrap()).execute(&mut *c).await.unwrap();
    let plain = raw_cols(&mut c, w, pid).await;
    assert_eq!(plain.0, before.descriptor_ext);
    assert!(matches!(store::get_wallet(&mut c, w).await, Err(StoreError::Sealed(_))), "with a key set, plaintext is refused, not read");
    assert!(seal::plaintext_left(&pool).await.unwrap() >= 7, "3 xpubs, 1 wallet row (both descriptors), changeset, psbt, ledger keys");

    let n = seal::seal_existing(&pool, &key).await.unwrap();
    drop(window);
    assert!(n.owner_xpubs >= 3 && n.descriptors >= 2 && n.changesets >= 1 && n.psbts >= 1 && n.ledger_keys >= 1, "{n:?}");
    let once = raw_cols(&mut c, w, pid).await;
    assert!(seal::is_sealed_text(&once.0) && seal::is_sealed_text(&once.1) && seal::is_sealed_json(&once.2));
    assert!(once.3.iter().all(|x| seal::is_sealed_text(x)) && seal::is_sealed_bytes(&once.4) && seal::is_sealed_json(&once.5));
    let dump = format!("{once:?}");
    assert!(before.owners.iter().all(|o| !dump.contains(&o.xpub)), "no xpub left in the raw columns");

    // Reads give back the original values.
    let after = store::get_wallet(&mut c, w).await.unwrap();
    assert_eq!((after.descriptor_ext.as_str(), after.descriptor_int.as_str()), (before.descriptor_ext.as_str(), before.descriptor_int.as_str()));
    assert_eq!(after.policy().unwrap(), p);
    assert_eq!(store::load_changeset(&mut c, w).await.unwrap(), Some(cs));
    assert_eq!(store::get_proposal(&mut c, pid).await.unwrap().psbt, psbt_before);
    assert_eq!(store::ledger_policies(&mut c, w).await.unwrap()[0].policy, lp);

    // Idempotent: a second run leaves the sealed values byte for byte.
    seal::seal_existing(&pool, &key).await.unwrap();
    assert_eq!(raw_cols(&mut c, w, pid).await, once);
    assert_eq!(seal::plaintext_left(&pool).await.unwrap(), 0);
}

/// A wrong key is refused at startup (canary) and can't open any stored value; a sealed value
/// moved to another row doesn't open either.
#[tokio::test]
async fn wrong_key_and_moved_ciphertext_fail() {
    use store::seal::{self, DataKey};
    use store::sqlx::Row;
    let pool = pool().await;
    let right = DataKey::from_bytes(&btc_safe_testkit::DATA_KEY);
    let wrong = DataKey::from_bytes(&[0x11; 32]);
    seal::check_key(&pool, &right).await.unwrap();
    assert!(matches!(seal::check_key(&pool, &wrong).await, Err(StoreError::Sealed(_))));
    assert!(seal::install(DataKey::from_bytes(&[0x11; 32])).is_err(), "a process never switches keys");

    // A restore without the canary row: the wrong key is checked against sealed data instead of
    // becoming the new canary.
    store::sqlx::query("DELETE FROM data_key_canary").execute(&pool).await.unwrap();
    assert!(matches!(seal::check_key(&pool, &wrong).await, Err(StoreError::Sealed(_))));
    seal::check_key(&pool, &right).await.unwrap();
    assert!(matches!(seal::check_key(&pool, &wrong).await, Err(StoreError::Sealed(_))));

    let mut c = pool.acquire().await.unwrap();
    let p = policy();
    let (a, b) = (
        store::insert_wallet(&mut c, "A", &p, OrderingMode::Parallel).await.unwrap(),
        store::insert_wallet(&mut c, "B", &p, OrderingMode::Parallel).await.unwrap(),
    );
    let raw: String = store::sqlx::query("SELECT descriptor_ext FROM wallets WHERE id = $1").bind(a).fetch_one(&mut *c).await.unwrap().get(0);
    assert_eq!(right.open_text(&seal::aad_descriptor(a, false), &raw).unwrap(), p.descriptor_string(Keychain::External).unwrap());
    assert!(wrong.open_text(&seal::aad_descriptor(a, false), &raw).is_err());

    // A PSBT sealed for one proposal doesn't open as another proposal in the same wallet: a DB
    // writer can't swap the transactions two proposals show.
    let (s1, prev1) = spend(&p, &[0], 10_000, 501);
    let (s2, prev2) = spend(&p, &[1], 20_000, 502);
    let (pa, pb) = (insert(&mut c, a, &p, &s1, &prev1, None, None).await.unwrap(), insert(&mut c, a, &p, &s2, &prev2, None, None).await.unwrap());
    let psbt_a: Vec<u8> = store::sqlx::query("SELECT psbt FROM proposals WHERE id = $1").bind(pa).fetch_one(&mut *c).await.unwrap().get(0);
    assert!(right.open_bytes(&seal::aad_psbt(a, pa), &psbt_a).is_ok());
    assert!(right.open_bytes(&seal::aad_psbt(a, pb), &psbt_a).is_err());
    store::sqlx::query("UPDATE proposals SET psbt = $2 WHERE id = $1").bind(pb).bind(&psbt_a).execute(&mut *c).await.unwrap();
    assert!(matches!(store::get_proposal(&mut c, pb).await, Err(StoreError::Sealed(_))));
    assert!(store::get_proposal(&mut c, pa).await.is_ok());

    // Copy A's sealed descriptor into B: B no longer loads, rather than loading A's keys.
    store::sqlx::query("UPDATE wallets SET descriptor_ext = $2 WHERE id = $1").bind(b).bind(&raw).execute(&mut *c).await.unwrap();
    assert!(matches!(store::get_wallet(&mut c, b).await, Err(StoreError::Sealed(_))));
    assert!(store::get_wallet(&mut c, a).await.is_ok());
}
