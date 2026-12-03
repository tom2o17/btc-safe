# Security policy

btc-safe is experimental and **signet-only**. It has not had an independent security audit.
Do not use it with real funds.

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Report them privately through
GitHub's [private vulnerability reporting](../../security/advisories/new) for this repository.

Include what you can: affected component, steps to reproduce or a proof-of-concept, and the
impact you expect. We aim to acknowledge reports within a week. Please give us a reasonable
window to fix the issue before disclosing it publicly.

## Scope and threat model

The server is **watch-only**: it stores xpubs and descriptors, never private keys, and never
signs. Owners sign on their own devices. The most valuable findings are ones that break those
guarantees or the checks around them, for example:

- getting a PSBT accepted, stored or finalized that differs from the server-built proposal
  (`crates/core/src/validate.rs`);
- making an attacker-controlled output pass as change, or a wrong receive address pass the
  browser's independent re-derivation (`web/lib/bitcoin.ts`);
- getting a hardware signer to sign something the user wasn't shown;
- private-key material reaching any non-test crate (enforced by `clippy.toml` and
  `scripts/check-watch-only.sh`);
- auth issues: session, CSRF, cross-wallet access, role bypass, 2FA bypass.

A compromised server can deny service or show wrong balances; that is a known limit, described
in [docs/ARCHITECTURE.md §6](docs/ARCHITECTURE.md#6-auth-and-security). Reports that it can
move funds or get a tampered transaction signed are in scope.

Out of scope: findings that need mainnet (it is refused in code), denial of service by volume
against a self-hosted instance, and issues in third-party dependencies with no impact here
(report those upstream).

The public signet demo linked from the README is fine for manual testing with your own accounts.
Please don't run automated scanners or load tests against it, and don't touch other users'
accounts or wallets; run your own instance for that (see the README).

## xpubs and descriptors are secrets

The server never holds private keys, but what it does hold is close to it. Treat every cosigner
xpub, and the wallet descriptor that combines them, as sensitive:

- **Today, with no new math:** BIP32 non-hardened derivation means an account xpub plus *any one*
  private key derived under it (a single receive or change key, leaked from a buggy signer or a
  bad backup) gives the account xprv, and with it every key of that owner, past and future.
- **Under a hypothetical secp256k1 break** (Shor, or a classical attack on 256-bit elliptic
  curves): someone holding the descriptor needs only **M discrete-log solves** (2 for a 2-of-3)
  to get M account xprvs and spend everything, at every address, whether or not it was ever
  used or spent from. Without the descriptor they need one solve per address, and only for
  addresses whose public keys are on chain (spent from or reused).

So btc-safe limits who sees them: viewers get no xpubs, descriptors, Ledger policies or PSBT
global xpubs. Proposers do get the xpubs and the descriptor, because signing and the browser's
change check need them, so treat proposer access as access to the descriptor. Only admins get
the BSMS export (`/backup`).

At rest, the server encrypts xpubs, descriptors, the BDK changeset, PSBTs and Ledger policies
with AES-256-GCM under `BTC_SAFE_DATA_KEY`, which is never stored in Postgres, so a database
dump or backup alone doesn't reveal them. The running server still decrypts them to derive
addresses, so this protects copies of the database, not a compromised server. It also doesn't
hide which addresses and coins belong to a wallet (proposal inputs and outputs, signatures and
transactions are stored in the clear). Backups and WAL archives taken before the first start
with a key still hold plaintext; so do dead row versions until Postgres vacuums them, so run
`VACUUM FULL owners, wallets, proposals, ledger_policies` after that first start.

Keep exported backups (BSMS, descriptor files, Caravan
JSON) as carefully as the devices themselves, and prefer a fresh wallet (new xpubs) over
reusing a descriptor that has been widely shared.
