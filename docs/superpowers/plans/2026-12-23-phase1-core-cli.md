# Phase 1 — Core + `mpass` Terminal App Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship a local-only, end-to-end-encrypted password manager for Linux: a Rust crypto crate, a core crate with a SQLite store, and the `mpass` CLI. Formats are already shaped for Phase 4 orgs and sharing.

**Architecture:** A Cargo workspace with three crates.
- `maurus-crypto` holds only primitives and the key hierarchy. It does no I/O.
- `maurus-core` holds the item schema, the signed vault log, the SQLite store and the `Session` API.
- `mpass` is a thin CLI over `Session`.

Every vault key is HPKE-wrapped to the owner's own identity, so sharing in Phase 4 only adds more wraps.

**Tech Stack:** Rust 1.97 stable.
- Crypto: `argon2` 0.6, `hkdf` 0.13 + `sha2`, `chacha20poly1305` 0.11 (XChaCha20-Poly1305), `hpke` 0.15, `x25519-dalek` 3, `ed25519-dalek` 3, `zeroize` 1.9, `secrecy` 0.10, `unicode-normalization`.
- Storage and encoding: `rusqlite` 0.44 (bundled), `postcard`, `serde`.
- Features: `totp-rs` 6.
- CLI and system: `clap` 4, `rpassword` 7, `rustix` (prctl/rlimit/mlock), `arboard` (with the Wayland data-control feature).
- Tests: `expectrl` (PTY end-to-end tests), `tempfile`.

**Spec:** `docs/superpowers/specs/2026-12-23-maurus-pass-design.md`. Read it before any task.

**Out of scope for Phase 1:** the org log, org root key, invites, roles and multi-member grants (spec §7.5, §8.1–8.3). Phase 1 pins the vault-key wrap format and the vault log, which are the parts local data depends on. The org-log record formats are designed and built in Phase 4, before any org data exists, so no migration is needed.

## Global Constraints

- **Two-agent review per commit.** Each task ends in exactly one commit. Before that commit lands:
  - two fresh reviewer agents read the staged diff independently: a **security reviewer** (crypto misuse, secret handling, trust boundaries, dependency changes) and a **correctness reviewer** (logic, tests, error handling, spec conformance);
  - both must approve, and every finding is fixed and re-reviewed;
  - safety findings beat UX findings;
  - the commit message ends with `Reviewed-by: security-review-agent` and `Reviewed-by: correctness-review-agent`, then the session attribution trailers.
- **Branch:** `claude/phase1-core-cli`, cut from `claude/design-spec`. Push after every commit. Open no PRs unless the user asks.
- **Unsafe code:** `#![forbid(unsafe_code)]` at the top of every crate's `lib.rs`/`main.rs`. Use `rustix` safe APIs for prctl, rlimit and mlock.
- **Licenses:** dependencies must be permissive only (MIT, Apache-2.0, BSD-2/3, ISC, Zlib, Unicode-3.0, CC0-1.0), enforced by `deny.toml`. Never copy code from Proton (GPL-3).
- **Secret types:** every secret type implements `Zeroize + ZeroizeOnDrop`, and its `Debug` prints `[REDACTED]`. No secret ever appears in errors, logs, argv or env.
- **Errors:** decryption and verification errors are a single opaque variant. They never say which check failed.
- **Argon2id parameters:**
  - default m = 262144 KiB, t = 3, p = 4;
  - floor m ≥ 65536 KiB, t ≥ 3;
  - ceiling m ≤ 4194304 KiB, t ≤ 20, p ≤ 16.
  - **No insecure parameters exist anywhere** (Task 3 ruling). Tests use `KdfParams::MINIMUM` (m = 65536, t = 3, p = 1, the floor); `argon2`/`blake2` are compiled at opt-level 3 in dev/test so this stays fast. The production binary must never enable `test-util` (a release build with it fails to compile).
- **Master password:** NFC-normalized before the KDF.
- **AAD encoding:** every AAD is built by `aad(label, parts)`, which writes the label and then each part, each prefixed by its length as a u32 big-endian. Labels are exactly:
  - `maurus/account-keys/v1`
  - `maurus/vault-meta/v1`
  - `maurus/item-key/v1`
  - `maurus/item-content/v1`
  - `maurus/export/v1`
- **HKDF:** `prk = HKDF-Extract(salt = secret_key_bytes, ikm = argon2_out)`, then:
  - `kek = Expand(prk, "maurus/kek/v1", 32)`
  - `auth_key = Expand(prk, "maurus/auth/v1", 32)`
- **IDs:** 16 random bytes from the OS RNG (`Id([u8; 16])`), displayed as lowercase hex.
- **Data directory:** `$XDG_DATA_HOME/maurus-pass/` (fallback `~/.local/share/maurus-pass/`).
  - The directory is 0700. The files `vault.db` and `secret-key` are 0600.
  - Refuse to run if permissions are looser, printing the `chmod` fix.
  - `MPASS_DATA_DIR` overrides the location, for tests and multiple profiles. It is not a secret.
- **Clipboard:** auto-clear after 30 s, and only if the clipboard still holds our value. Set with `exclude_from_history`. **Never** fall back to printing a secret when the clipboard is unavailable.
- **CI:** `.github/workflows/ci.yml` runs `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --workspace` and `cargo deny check`. Third-party actions are pinned by full commit SHA.

## Review Focus

1. **Wrong master password or wrong/missing Secret Key.** The user sees one message, "Could not unlock: wrong master password or Secret Key", with exit code 2. It never says which one was wrong, never panics, and leaves the files untouched. (Tests: Task 9 `unlock_wrong_password_and_wrong_secret_key_same_error`; Task 12 `e2e_wrong_password`.)
2. **Corrupt or truncated `vault.db` or `secret-key`.** The app fails closed with a clear message and never rewrites or "repairs" the file. (Tests: Task 8 `open_rejects_corrupt_db`; Task 9 `unlock_rejects_malformed_secret_key_file`.)
3. **No TTY**, for example piped stdin or cron. The password prompt refuses with "mpass needs an interactive terminal to read the master password". It never reads the password from stdin. (Test: Task 12 `e2e_no_tty_refuses`.)
4. **No clipboard**, for example over SSH or with no Wayland/X display. `--copy` fails with "No clipboard available; use `mpass show ITEM --reveal`", exit code 3, and the secret is not printed. (Test: Task 14 `copy_without_display_does_not_print_secret`.)
5. **Two `mpass` processes writing at once.** SQLite `busy_timeout` is 5000 ms and all writes go through transactions. Both writes land, or one fails with "vault is busy, try again", and the log chain stays valid. (Test: Task 8 `concurrent_writers_keep_log_valid`.)

---

### Task 1: Workspace scaffold, CI, dependency policy, review process

**Files:**
- Create:
  - `Cargo.toml` (workspace, `resolver = "3"`, shared `[workspace.dependencies]` with the versions above)
  - `rust-toolchain.toml` (`channel = "1.97"`, components `rustfmt`, `clippy`)
  - `deny.toml`
  - `.github/workflows/ci.yml`
  - `.gitignore`
  - `crates/maurus-crypto/{Cargo.toml,src/lib.rs}`
  - `crates/maurus-core/{Cargo.toml,src/lib.rs}`
  - `crates/mpass/{Cargo.toml,src/main.rs}`
  - `CONTRIBUTING.md` (the two-agent review rule from Global Constraints, verbatim)
  - `SECURITY.md` (threat model summary: spec §3, §7, §9a)

**Interfaces:**
- Produces: three compiling crates, each with `#![forbid(unsafe_code)]`.

- [ ] **Step 1:** Add a smoke test `crates/maurus-crypto/src/lib.rs::tests::workspace_builds` that asserts `true`.
- [ ] **Step 2:** Run `cargo test --workspace`. Expected: 1 passed.
- [ ] **Step 3:** Write `deny.toml`:
  - licenses `allow` = the list in Global Constraints;
  - `[advisories] yanked = "deny"`;
  - `[bans] multiple-versions = "warn"`;
  - `[sources] unknown-registry = "deny"`, `unknown-git = "deny"`.
- [ ] **Step 4:** Run `cargo deny check` (install with `cargo install cargo-deny --locked`). Expected: `advisories ok, bans ok, licenses ok, sources ok`.
- [ ] **Step 5:** Write `ci.yml` with the four checks. Push, and confirm the run is green on GitHub.
- [ ] **Step 6:** Commit `chore: scaffold workspace, CI and dependency policy`, after both reviews.

### Task 2: Secret types and AEAD

**Files:**
- Create: `crates/maurus-crypto/src/{error.rs,secret.rs,aead.rs}`

**Interfaces:**
- Produces:
  - `pub enum CryptoError { Decrypt, InvalidParams, InvalidEncoding, BadSignature }`
    - `Display`: Decrypt / BadSignature → "decryption or verification failed".
  - `pub struct Key32` — zeroizing, no `Clone`.
    - `Key32::random() -> Key32`
    - `Key32::from_bytes([u8; 32]) -> Key32`
    - `fn expose(&self) -> &[u8; 32]`
  - `pub fn aad(label: &str, parts: &[&[u8]]) -> Aad` (newtype, private field; the only way to build AAD)
  - `pub fn seal(key: &Key32, aad: &Aad, plaintext: &[u8]) -> Vec<u8>`
    - Output is `nonce(24) || ciphertext+tag`, with an XChaCha20-Poly1305 random nonce.
  - `pub fn open(key: &Key32, aad: &Aad, sealed: &[u8]) -> Result<SecretBytes, CryptoError>`
  - `pub struct SecretBytes` — redacted Debug, no Clone/PartialEq, `expose() -> &[u8]`, Zeroize + ZeroizeOnDrop

- [ ] **Step 1: Write the failing tests** in `aead.rs`:
  - `seal_open_roundtrip`
  - `open_fails_wrong_key`
  - `open_fails_wrong_aad`
  - `open_fails_flipped_bit` — every byte position of a 1-byte plaintext's output.
  - `open_fails_truncated` — lengths 0, 23, 24, 39.
  - `aad_is_unambiguous` — asserts `aad("l", &[b"ab", b"c"]) != aad("l", &[b"a", b"bc"])`.
  - `key_debug_is_redacted` — asserts `format!("{:?}", Key32::random()) == "Key32([REDACTED])"`.
  - `nonces_differ` — two seals of the same input differ.
- [ ] **Step 2:** Run `cargo test -p maurus-crypto`. Expected: FAIL (unresolved items).
- [ ] **Step 3:** Implement the items listed under Interfaces.
- [ ] **Step 4:** Run `cargo test -p maurus-crypto`. Expected: all pass.
- [ ] **Step 5:** Commit `feat(crypto): zeroizing keys and XChaCha20-Poly1305 seal/open`.

### Task 3: KDF, Secret Key, master-key derivation

**Files:**
- Create: `crates/maurus-crypto/src/{kdf.rs,secret_key.rs}`

**Interfaces:**
- Consumes: `Key32` and `CryptoError` (Task 2).
- Produces:
  - `pub struct KdfParams { pub m_kib: u32, pub t: u32, pub p: u32 }`
    - `KdfParams::DEFAULT`
    - `fn validate(&self) -> Result<(), CryptoError>` — enforces the floor and ceiling.
    - `pub const MINIMUM: KdfParams` (the floor), used by tests; `pub const MAXIMUM`.
  - `pub struct Salt(pub [u8; 16])` with `Salt::random()`.
  - `pub struct SecretKey` — zeroizing, 16 bytes.
    - `SecretKey::generate()`
    - `fn to_display(&self) -> Zeroizing<String>`
    - `SecretKey::parse(&str) -> Result<SecretKey, CryptoError>`
    - `fn last_group(&self) -> Zeroizing<String>`
  - `pub struct DerivedKeys { pub kek: Key32, pub auth_key: Key32 }`
  - `pub fn derive(password: &SecretString, salt: &Salt, sk: &SecretKey, params: &KdfParams) -> Result<DerivedKeys, CryptoError>`
    - Validates params first, then NFC-normalizes the password, then runs Argon2id and the HKDF split.
- **Secret Key display format:** `M1-` + Crockford base32 of the 16 bytes (26 characters, grouped 6-5-5-5-5 with `-`) + `-` + 2 checksum characters. The checksum is `N mod 1021` (N = the 16 bytes as a big-endian u128), encoded as 2 Crockford characters. 1021 is prime, so every single-character typo and every adjacent transposition is detected (Task 3 review ruling). Non-zero padding bits are rejected.
  - `parse` is case-insensitive.
  - It maps `I`/`L` → `1` and `O` → `0`, and ignores the dashes.
  - It rejects a wrong prefix, a wrong length or a checksum mismatch.

- [ ] **Step 1: Write the failing tests:**
  - `secret_key_display_roundtrip`
  - `secret_key_parse_tolerates_case_and_confusables`
  - `secret_key_parse_rejects_single_char_typo` — for each of the 26 data positions.
  - `secret_key_parse_rejects_wrong_prefix`
  - `params_validate_rejects_below_floor` (m = 65535; t = 2)
  - `params_validate_rejects_above_ceiling` (m = 4194305; t = 21; p = 17)
  - `derive_is_deterministic`
  - `derive_differs_by_secret_key`
  - `derive_differs_by_salt`
  - `derive_nfc_equivalence` — `"é"` as U+00E9 vs U+0065 U+0301 gives the same keys.
  - `kek_and_auth_key_differ`
  - `derive_test_vector` — fixed password `"correct horse"`, salt `[1u8; 16]`, sk `[2u8; 16]`, params m = 65536, t = 3, p = 1. Asserts the hex of `kek` and `auth_key`.
    - Generate the vector once with an independent script: Python `argon2-cffi` low-level `hash_secret_raw` + `cryptography` HKDF. Commit the script under `tools/vectors/derive.py`. The Rust test asserts the script's output.
- [ ] **Step 2:** Run the tests. Expected: FAIL.
- [ ] **Step 3:** Implement the items listed under Interfaces.
- [ ] **Step 4:** Run the tests. Expected: all pass, and the vector matches the Python output.
- [ ] **Step 5:** Commit `feat(crypto): Argon2id + Secret Key derivation`.

### Task 4: Account identity

**Files:**
- Create: `crates/maurus-crypto/src/identity.rs`

**Interfaces:**
- Produces:
  - `pub struct AccountKeys` — holds `x25519_dalek::StaticSecret` and `ed25519_dalek::SigningKey`; zeroizing.
  - `pub struct PublicIdentity { pub x25519: [u8; 32], pub ed25519: [u8; 32] }` — `Clone`, `Eq`, serde.
  - `AccountKeys::generate()`
  - `fn public(&self) -> PublicIdentity`
  - `fn seal(&self, kek: &Key32, account_id: &[u8; 16]) -> Vec<u8>`
    - Serializes the 64 secret bytes and seals them with AAD `aad("maurus/account-keys/v1", &[account_id])`.
  - `AccountKeys::unseal(kek, account_id, &[u8]) -> Result<AccountKeys, CryptoError>`
  - `fn sign(&self, label: &str, parts: &[&[u8]]) -> [u8; 64]` — signs `aad(label, parts)` bytes; label must start with `maurus/sig/` (Task 4 review ruling: domain-separated signatures, no raw-bytes API)
  - `pub fn verify(signer: &PublicIdentity, label: &str, parts: &[&[u8]], sig: &[u8; 64]) -> Result<(), CryptoError>` — `verify_strict`, and rejects non-canonical or torsioned Ed25519 keys
    - Uses `verify_strict`.

- [ ] **Step 1: Write the failing tests:**
  - `seal_unseal_roundtrip_same_public`
  - `unseal_wrong_kek_fails`
  - `unseal_wrong_account_id_fails`
  - `sign_verify_ok`
  - `verify_rejects_other_key`
  - `verify_rejects_modified_msg`
- [ ] **Step 2:** Run the tests. Expected: FAIL.
- [ ] **Step 3:** Implement the items listed under Interfaces.
- [ ] **Step 4:** Run the tests. Expected: PASS.
- [ ] **Step 5:** Commit `feat(crypto): account identity keys`.

### Task 5: Vault keys (HPKE wrap) and item encryption

**Files:**
- Create: `crates/maurus-crypto/src/{vault_key.rs,item.rs,padding.rs}`

**Interfaces:**
- Produces:
  *(Updated after the Task 5 review; this is the shipped API.)*
  - `pub struct VaultKey` — private `vault_id`, `version` and `key`, with getters `pub fn vault_id(&self) -> &[u8; 16]` and `pub fn version(&self) -> u32`.
    - `VaultKey::generate(vault_id: [u8; 16], version: u32)`
    - `pub fn commitment(&self) -> [u8; 32]` — spec §7.3.
  - `pub fn wrap_for(&self, member_id: &[u8; 16], recipient: &PublicIdentity) -> Result<Vec<u8>, CryptoError>`
    - HPKE base mode with DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and ChaCha20Poly1305.
    - `info = aad("maurus/vault-key-wrap/v1", &[vault_id, member_id, version_be])`
    - Output: `encapped_key(32) || ciphertext`.
    - Refuses low-order recipient keys.
  - `VaultKey::unwrap(me: &AccountKeys, vault_id: &[u8; 16], member_id: &[u8; 16], version: u32, wrapped: &[u8], expected_commitment: &[u8; 32]) -> Result<VaultKey, CryptoError>`
    - Recomputes the commitment and compares it in constant time.
    - `expected_commitment` must come from a verified grant that matches the vault log's single commitment for this (vault, version).
  - `pub const GRANT_SIG_LABEL: &str = "maurus/sig/vault-key-grant/v1"`
  - `pub struct Grant<'a> { pub vault_id: &'a [u8; 16], pub version: u32, pub member_id: &'a [u8; 16], pub recipient: &'a PublicIdentity, pub level: u8, pub commitment: &'a [u8; 32], pub wrapped: &'a [u8] }`
  - `pub fn sign_grant(granter: &AccountKeys, grant: &Grant) -> [u8; 64]`
  - `pub fn verify_grant(granter: &PublicIdentity, grant: &Grant, sig: &[u8; 64]) -> Result<(), CryptoError>`
  - `pub struct ItemKey` — carries its `vault_id` and `item_id`.
    - `ItemKey::generate(vault_id: [u8; 16], item_id: [u8; 16]) -> Self` (by value)
    - getters `pub fn vault_id(&self) -> &[u8; 16]`, `pub fn item_id(&self) -> &[u8; 16]`
  - `pub fn seal_item_key(vk: &VaultKey, ik: &ItemKey) -> Result<Vec<u8>, CryptoError>` — refuses an item key from another vault.
  - `pub fn open_item_key(vk: &VaultKey, item_id: &[u8; 16], sealed: &[u8]) -> Result<ItemKey, CryptoError>`
  - `pub fn seal_content(ik: &ItemKey, revision: u64, plaintext: &[u8]) -> Vec<u8>`
  - `pub fn open_content(ik: &ItemKey, revision: u64, sealed: &[u8]) -> Result<SecretBytes, CryptoError>`
  - `pub fn seal_vault_meta(vk: &VaultKey, plaintext: &[u8]) -> Vec<u8>`
  - `pub fn open_vault_meta(vk: &VaultKey, sealed: &[u8]) -> Result<SecretBytes, CryptoError>`
- **Padding** (`padding.rs`): plaintext becomes `u32 BE length || data || zeros`. The total is padded to the next power of two, at least 256 and at most 65536. Beyond that it is padded to the next multiple of 65536. Unpad rejects a length larger than the buffer, non-zero padding, and any total size other than the exact bucket.

- [ ] **Step 1: Write the failing tests:**
  - `wrap_unwrap_roundtrip`
  - `unwrap_fails_for_other_recipient`
  - `unwrap_fails_wrong_vault_id`
  - `unwrap_fails_wrong_member_id`
  - `unwrap_fails_wrong_version`
  - `item_key_bound_to_item_id` — opening under a different `item_id` fails.
  - `content_bound_to_revision` — opening with revision − 1 fails.
  - `content_bound_to_vault` — fails under another `vault_id`.
  - `padding_sizes` — lengths 0 → 256, 252 → 256, 253 → 512, 70000 → 131072.
  - `ciphertexts_of_similar_lengths_match` — 10- and 200-byte contents give equal sealed lengths.
  - `unpad_rejects_bad_length`
- [ ] **Step 2:** Run the tests. Expected: FAIL.
- [ ] **Step 3:** Implement the items listed under Interfaces.
- [ ] **Step 4:** Run the tests. Expected: PASS.
- [ ] **Step 5:** Commit `feat(crypto): HPKE vault key wraps and bound item encryption`.

### Task 6: Item schema and canonical encoding

**Files:**
- Create: `crates/maurus-core/src/{ids.rs,model.rs,encoding.rs}`

**Interfaces:**
- Produces:
  - `pub struct Id(pub [u8; 16])`
    - `Id::random()`
    - `Display` (hex)
    - `Id::parse_hex`
    - type aliases `VaultId`, `ItemId`, `AccountId`
  - `pub struct ItemV1 { pub title: String, pub kind: ItemKind, pub notes: Zeroizing<String>, pub fields: Vec<CustomField> }`
  - `pub enum ItemKind { Login { username: String, password: Zeroizing<String>, urls: Vec<String>, totp: Option<Zeroizing<String>> }, Note }`
  - `pub struct CustomField { pub name: String, pub value: Zeroizing<String>, pub hidden: bool }`
  - `pub fn encode_item(&ItemV1) -> Zeroizing<Vec<u8>>`
    - Output is the byte `0x01` (schema version) followed by postcard.
  - `pub fn decode_item(&[u8]) -> Result<ItemV1, CoreError>`
  - `pub enum CoreError { Locked, Crypto, Integrity(&'static str), NotFound, Ambiguous(Vec<String>), Busy, Io(String), InvalidInput(&'static str) }`
    - `Integrity` messages never contain secrets.
- `ItemV1`'s `Debug` must redact `password`, `notes`, `totp` and hidden field values.

- [ ] **Step 1: Write the failing tests:**
  - `encode_decode_roundtrip_login`
  - `encode_decode_roundtrip_note`
  - `encoding_is_deterministic` — encoding the same item twice gives equal bytes.
  - `decode_rejects_unknown_version` (`0x02`)
  - `decode_rejects_trailing_bytes`
  - `item_debug_redacts_secrets` — the `Debug` output does not contain the password string.
- [ ] **Step 2:** Run the tests. Expected: FAIL.
- [ ] **Step 3:** Implement the items listed under Interfaces.
- [ ] **Step 4:** Run the tests. Expected: PASS.
- [ ] **Step 5:** Commit `feat(core): versioned item schema`.

### Task 7: Signed, hash-chained vault log

**Files:**
- Create: `crates/maurus-core/src/vault_log.rs`

**Interfaces:**
- Consumes: `AccountKeys::sign` and `verify` (Task 4).
- Produces:
  - `pub enum Op { Create = 1, Update = 2, Delete = 3 }`
  - `pub struct LogEntry { pub vault_id: VaultId, pub seq: u64, pub prev_hash: [u8; 32], pub op: Op, pub item_id: ItemId, pub revision: u64, pub content_hash: [u8; 32], pub author: AccountId, pub signature: [u8; 64] }`
  - Signature: `sign("maurus/sig/vault-log/v1", parts)` where parts = every field except `signature`, each as fixed-width big-endian bytes.
  - `fn signing_bytes(&self) -> Vec<u8>` = `aad("maurus/sig/vault-log/v1", parts).as_bytes()` (used for the hash).
  - `fn hash(&self) -> [u8; 32]`
    - SHA-256 of the signing bytes plus the signature.
  - `LogEntry::new_signed(prev: Option<&LogEntry>, vault_id, op, item_id, revision, content_hash, author: AccountId, keys: &AccountKeys) -> LogEntry`
    - Genesis: `seq = 0`, `prev_hash = [0; 32]`.
  - `pub fn verify_chain(entries: &[LogEntry], vault_id: VaultId, lookup: impl Fn(&AccountId) -> Option<PublicIdentity>) -> Result<[u8; 32], CoreError>`
    - Returns the head hash. It checks:
      - seq is contiguous from 0;
      - `prev_hash` links each entry to the one before;
      - `vault_id` matches;
      - signatures are valid;
      - for each item, revisions strictly increase and start at 1 with `Create`;
      - nothing follows a `Delete`.
  - `content_hash` = SHA-256 of the item's `sealed_content` (the ciphertext). For `Delete` it is `[0; 32]`.

- [ ] **Step 1: Write the failing tests:**
  - `chain_of_three_verifies`
  - `rejects_gap_in_seq`
  - `rejects_reordered_entries`
  - `rejects_tampered_prev_hash`
  - `rejects_bad_signature`
  - `rejects_unknown_author`
  - `rejects_entry_from_other_vault`
  - `rejects_revision_rollback`
  - `rejects_update_after_delete`
  - `rejects_truncation_against_known_head` — `verify_chain` on the shorter list returns a different head than the stored head.
- [ ] **Step 2:** Run the tests. Expected: FAIL.
- [ ] **Step 3:** Implement the items listed under Interfaces.
- [ ] **Step 4:** Run the tests. Expected: PASS.
- [ ] **Step 5:** Commit `feat(core): signed hash-chained vault log`.

### Task 8: SQLite store and data-dir security

**Files:**
- Create: `crates/maurus-core/src/{store.rs,datadir.rs}`
- Create: `crates/maurus-core/src/migrations/0001_init.sql`

**Interfaces:**
- Produces:
  - `pub struct DataDir { pub root: PathBuf }`
    - `DataDir::resolve() -> Result<DataDir, CoreError>` — reads `MPASS_DATA_DIR` or the XDG location.
    - `fn create_secure(&self) -> Result<(), CoreError>` — 0700.
    - `fn check_permissions(&self) -> Result<(), CoreError>` — dir 0700, files 0600, owned by the current uid; the error carries the `chmod` hint.
    - `fn db_path()`, `fn secret_key_path()`
  - `pub struct Store` — owns a `rusqlite::Connection`.
    - `Store::create(path) -> Result<Store, CoreError>` — fails if the file exists.
    - `Store::open(path) -> Result<Store, CoreError>`
    - Raw row CRUD for each table below, all inside `fn tx<T>(&mut self, f: impl FnOnce(&Transaction) -> Result<T, CoreError>) -> Result<T, CoreError>`.
- **Schema:**
  - `meta(key TEXT PK, value BLOB)` — includes `schema_version = 1`.
  - `account(id BLOB PK, kdf_m INT, kdf_t INT, kdf_p INT, salt BLOB, sealed_keys BLOB, x25519_pub BLOB, ed25519_pub BLOB)`
  - `vaults(id BLOB PK, sealed_meta BLOB, current_key_version INT, deleted INT DEFAULT 0)`
  - `vault_key_wraps(vault_id, key_version, member_id, wrapped BLOB, level INT, signer_id BLOB, signature BLOB, PK(vault_id, key_version, member_id))`
  - `items(id BLOB PK, vault_id BLOB, revision INT, vault_key_version INT, sealed_item_key BLOB, sealed_content BLOB, author_id BLOB, created INT, updated INT, deleted INT DEFAULT 0)`
  - `vault_log(vault_id BLOB, seq INT, entry BLOB, PK(vault_id, seq))`
- **Connection setup:**
  - `PRAGMA journal_mode = WAL`, `foreign_keys = ON`, `secure_delete = ON`.
  - `busy_timeout` 5000 ms.
  - `SQLITE_BUSY` maps to `CoreError::Busy`.
  - New files are created with umask 0o077.

- [ ] **Step 1: Write the failing tests:**
  - `create_sets_0600_and_dir_0700`
  - `check_permissions_rejects_0644_db`
  - `check_permissions_rejects_0755_dir`
  - `create_refuses_existing_file`
  - `open_rejects_corrupt_db` — write 4 KiB of `0xAB`; expect an error, and the file bytes are unchanged afterwards.
  - `open_rejects_unknown_schema_version`
  - `tx_rolls_back_on_error`
  - `concurrent_writers_keep_log_valid` — two threads with separate connections each append 50 log rows inside transactions; afterwards seq is contiguous 0..100, with no duplicates.
- [ ] **Step 2:** Run the tests. Expected: FAIL.
- [ ] **Step 3:** Implement the items listed under Interfaces.
- [ ] **Step 4:** Run the tests. Expected: PASS.
- [ ] **Step 5:** Commit `feat(core): SQLite store with permission checks`.

### Task 9: `Session` — account init, unlock, vaults, items

**Files:**
- Create: `crates/maurus-core/src/{session.rs,resolve.rs}`
- Test: `crates/maurus-core/tests/session.rs`

**Interfaces:**
- Consumes: Tasks 2–8.
- Produces:
  - `pub struct Session` — holds `AccountId`, `AccountKeys`, `Store` and the cached unwrapped `VaultKey`s; zeroizes on drop.
  - `Session::init(dir: &DataDir, password: &SecretString, params: KdfParams) -> Result<(Session, SecretKey), CoreError>`
    - Creates the data dir and the DB.
    - Generates the `SecretKey` and writes it, as `to_display()` plus a newline, to `secret-key` with mode 0600.
    - Creates the account and a default vault named `Personal`.
  - `Session::unlock(dir: &DataDir, password: &SecretString) -> Result<Session, CoreError>`
    - Checks permissions, then reads and parses `secret-key`.
    - Derives the keys and unseals the account keys.
    - Every failure of the parse, derive or unseal step returns `CoreError::Crypto`, which the CLI shows as the single message in Review Focus 1. A malformed `secret-key` file returns the same error.
  - `fn secret_key(&self) -> Result<SecretKey, CoreError>` — re-reads the file, for the emergency kit.
  - Vault methods:
    - `fn create_vault(&mut self, name: &str) -> Result<VaultId, CoreError>`
      - Generates a vault key at version 1 and wraps it to self.
      - The wrap is signed by self with level Manage (3).
      - Seals the name with `seal_vault_meta`.
    - `fn list_vaults(&mut self) -> Result<Vec<(VaultId, String)>, CoreError>`
    - `fn rename_vault(&mut self, id: VaultId, name: &str) -> Result<(), CoreError>`
    - `fn delete_vault(&mut self, id: VaultId) -> Result<(), CoreError>` — refuses a non-empty vault with `InvalidInput("vault not empty")`.
  - Item methods:
    - `fn add_item(&mut self, vault: VaultId, item: &ItemV1) -> Result<ItemId, CoreError>` — writes the item row and a `Create` log entry in one transaction.
    - `fn update_item(&mut self, id: ItemId, item: &ItemV1) -> Result<(), CoreError>` — revision + 1, with a fresh nonce under the same item key; adds an `Update` entry.
    - `fn delete_item(&mut self, id: ItemId) -> Result<(), CoreError>` — tombstone plus a `Delete` entry; overwrites the sealed content with an empty blob.
    - `fn get_item(&mut self, id: ItemId) -> Result<ItemV1, CoreError>`
    - `fn list_items(&mut self, vault: Option<VaultId>, query: Option<&str>) -> Result<Vec<ItemSummary>, CoreError>`
      - `pub struct ItemSummary { pub id: ItemId, pub vault: VaultId, pub title: String, pub username: Option<String>, pub urls: Vec<String> }` — never the password.
      - The query is a case-insensitive substring match on title, username and urls.
  - `fn change_password(&mut self, dir: &DataDir, old: &SecretString, new: &SecretString) -> Result<(), CoreError>`
    - Re-verifies `old`, then reseals the account keys with a new salt in one transaction.
  - `fn resolve_item(&mut self, query: &str) -> Result<ItemId, CoreError>` (in `resolve.rs`). Matches in order:
    1. A hex id prefix of at least 4 characters.
    2. A case-insensitive exact title.
    3. A unique substring.

    If more than one item matches at any step, it returns `Ambiguous(titles with id prefixes)`.
- **Every read verifies, before any decryption is returned:**
  - the vault log chain (`verify_chain`, with self as the only known author);
  - that the item's latest log entry matches the item row's `revision` and SHA-256(`sealed_content`);
  - that the vault-key wrap signature verifies against a signer holding level 3.

  Any failure returns `CoreError::Integrity(..)`.

- [ ] **Step 1: Write the failing tests** in `tests/session.rs`, using `KdfParams::MINIMUM` and a `tempfile` dir:
  - `init_then_unlock`
  - `init_creates_personal_vault`
  - `unlock_wrong_password_and_wrong_secret_key_same_error` — both give `CoreError::Crypto` with identical `Display`.
  - `unlock_rejects_malformed_secret_key_file` — `CoreError::Crypto`, and the file is unchanged.
  - `add_get_roundtrip`
  - `update_bumps_revision`
  - `delete_then_get_is_not_found`
  - `list_items_never_contains_password` — the debug string of the summaries lacks the password.
  - `list_query_matches_url`
  - `resolve_exact_beats_substring`
  - `resolve_ambiguous_lists_candidates`
  - `change_password_then_unlock_with_new_only`
  - `db_contains_no_plaintext` — after adding an item titled `ZZTITLE` with password `ZZSECRET`, the raw bytes of `vault.db` (and the `-wal` file) contain neither string.
  - `tampered_sealed_content_is_integrity_error` — flip a byte via raw SQL, then `get_item` errors.
  - `swapped_items_detected` — exchange two items' `sealed_content` via SQL, then error.
  - `deleted_log_row_detected` — delete the last `vault_log` row, then error.
- [ ] **Step 2:** Run `cargo test -p maurus-core --features test-util`. Expected: FAIL.
- [ ] **Step 3:** Implement the items listed under Interfaces.
- [ ] **Step 4:** Run the tests. Expected: PASS.
- [ ] **Step 5:** Commit `feat(core): session API with verified reads`.

### Task 10: Password generator and TOTP

**Files:**
- Create:
  - `crates/maurus-core/src/{generator.rs,totp.rs}`
  - `crates/maurus-core/data/eff_large_wordlist.txt`
- Vendor the EFF large wordlist (7776 words, CC-BY 3.0) from a copy published on crates.io or GitHub. Record the source and SHA-256 in `data/README.md`.

**Interfaces:**
- Produces:
  - `pub struct CharsetOpts { pub length: usize, pub lower: bool, pub upper: bool, pub digits: bool, pub symbols: bool }`
    - `Default` = 20, all classes on.
  - `pub fn generate_password(o: &CharsetOpts) -> Result<Zeroizing<String>, CoreError>`
    - Uses `OsRng`, with rejection sampling (no modulo bias).
    - Guarantees at least one character from each enabled class.
    - Length must be 8..=128.
  - `pub fn generate_passphrase(words: usize, sep: char) -> Result<Zeroizing<String>, CoreError>`
    - Default 6 words; allowed range 4..=20.
  - `pub fn totp_now(secret: &str, now_unix: u64) -> Result<(Zeroizing<String>, u64), CoreError>`
    - Accepts an `otpauth://` URI or raw base32.
    - Returns the code and the seconds remaining.

- [ ] **Step 1: Write the failing tests:**
  - `wordlist_has_7776_unique_words`
  - `password_length_and_classes`
  - `password_rejects_all_classes_off`
  - `password_rejects_len_7_and_129`
  - `passphrase_word_count`
  - `password_no_obvious_bias` — 20000 one-character draws over the digits charset; each digit count is within 1700..2300.
  - `totp_rfc6238_vector` — SHA1 secret `"12345678901234567890"` at T = 59 gives `"94287082"` with 8 digits (via URI).
  - `totp_accepts_base32`
  - `totp_rejects_garbage`
- [ ] **Step 2:** Run the tests. Expected: FAIL.
- [ ] **Step 3:** Implement the items listed under Interfaces.
- [ ] **Step 4:** Run the tests. Expected: PASS.
- [ ] **Step 5:** Commit `feat(core): password/passphrase generator and TOTP`.

### Task 11: Process hygiene and TTY prompt

**Files:**
- Create: `crates/mpass/src/{hygiene.rs,prompt.rs}`

**Interfaces:**
- Produces:
  - `pub enum CliError { NoTty, NoClipboard, Usage(String), Core(CoreError) }` in `crates/mpass/src/error.rs`, with `fn exit_code(&self) -> i32` mapping to the codes in Task 12.
  - `pub fn harden_process() -> Vec<&'static str>`
    - `rustix::process::set_dumpable(false)`
    - `setrlimit(Core, 0, 0)`
    - Tries `mlockall(CURRENT | FUTURE)`; on failure, returns the warning `"memory locking unavailable; secrets may reach swap"`.
    - Called first thing in `main`.
  - `pub fn prompt_secret(label: &str) -> Result<SecretString, CliError>`
    - Opens `/dev/tty` and reads without echo (`rpassword::prompt_password`).
    - If `/dev/tty` cannot be opened, returns `CliError::NoTty`, shown as "mpass needs an interactive terminal to read the master password".
  - `pub fn prompt_new_master() -> Result<SecretString, CliError>`
    - Asks twice; they must match.
    - Minimum 12 characters; rejects passwords that appear in the top 10k common list (bundled, any permissive-licensed list).
  - `pub fn prompt_line(label) -> Result<String, CliError>` — non-secret input from `/dev/tty`.

- [ ] **Step 1: Write the failing tests:**
  - `harden_makes_process_non_dumpable` — after the call, `rustix::process::dumpable()` is false.
  - `core_limit_zero`
  - `new_master_rejects_short`
  - `new_master_rejects_common` (`"password1234"`)
  - The prompt helpers take a `&mut impl BufRead + Write` seam internally, so they can be unit-tested; the public functions bind it to `/dev/tty`.
- [ ] **Step 2:** Run the tests. Expected: FAIL.
- [ ] **Step 3:** Implement the items listed under Interfaces.
- [ ] **Step 4:** Run the tests. Expected: PASS.
- [ ] **Step 5:** Commit `feat(cli): process hardening and tty-only prompts`.

### Task 12: CLI — init, unlock, emergency kit, vault and item commands

**Files:**
- Create: `crates/mpass/src/{cli.rs,commands/{mod.rs,init.rs,vault.rs,item.rs,gen.rs,totp.rs}}`
- Test: `crates/mpass/tests/e2e.rs` (uses `expectrl` to drive a real PTY; `MPASS_DATA_DIR` points at a tempdir; `init` uses the normal DEFAULT params — fast enough because argon2 is optimized in dev builds; there is no fast-KDF switch)

**Interfaces:**
- Consumes: `Session` (Task 9), generators (Task 10), prompts (Task 11).
- **Commands** (clap derive), as in spec §9:
  - `init`
  - `emergency-kit`
  - `vault list|create NAME|rename VAULT NAME|delete VAULT`
  - `add login|note [--vault V] [--generate]`
  - `list [--vault V] [QUERY]`
  - `show ITEM [--reveal]`
  - `edit ITEM`
  - `rm ITEM` — asks "Delete '<title>'? [y/N]".
  - `gen [--length N | --words N] [--no-symbols] [--no-digits] [--no-upper]`
  - `totp ITEM`
- **`init` flow:**
  1. `prompt_new_master`.
  2. Create the account.
  3. Print the Secret Key with the warning: "Write this down and keep it safe. You need it plus your master password to unlock on a new device. Losing both this key and every device means losing your account."
  4. Require the user to retype the Secret Key's last group; retry up to 3 times, then abort and delete the created data dir.
- **Rendering:**
  - `show` without `--reveal` prints the password as `••••••••`.
  - `gen` prints the generated secret. It was explicitly requested and is not stored.
- **Exit codes:**
  - 0 — ok
  - 1 — usage
  - 2 — unlock failed
  - 3 — clipboard unavailable
  - 4 — integrity failure: "Vault integrity check failed — data may have been tampered with. Do not trust this vault; restore from backup."
  - 5 — not found or ambiguous
  - 6 — busy

- [ ] **Step 1: Write the failing e2e tests:**
  - `e2e_init_then_add_list_show`
  - `e2e_wrong_password` — exit 2, with the exact single message.
  - `e2e_no_tty_refuses` — run with stdin from a pipe and no controlling tty (`setsid`); exit code ≠ 0 and the NoTty message.
  - `e2e_show_masks_without_reveal`
  - `e2e_rm_requires_confirmation`
  - `e2e_secret_never_in_argv` — clap has no flag accepting a password; assert `--help` for `add` lists no `--password`.
  - `e2e_init_aborts_on_wrong_confirmation` — the data dir is removed.
- [ ] **Step 2:** Run `cargo test -p mpass --features test-util`. Expected: FAIL.
- [ ] **Step 3:** Implement the commands listed under Interfaces.
- [ ] **Step 4:** Run the tests. Expected: PASS.
- [ ] **Step 5:** Commit `feat(cli): init, vault and item commands`.

### Task 13: Change password and encrypted export

**Files:**
- Create:
  - `crates/maurus-core/src/export.rs`
  - `crates/mpass/src/commands/{passwd.rs,export.rs}`

**Interfaces:**
- Produces:
  - `pub fn export_encrypted(s: &mut Session, passphrase: &SecretString, params: KdfParams) -> Result<Vec<u8>, CoreError>`
  - `pub fn decrypt_export(bytes: &[u8], passphrase: &SecretString) -> Result<Vec<(String, Vec<ItemV1>)>, CoreError>`
  - **Format:**
    - Header: `b"MPASSEXP"`, `u16 BE` version 1, then m, t, p as `u32 BE` each, then the 16-byte salt.
    - Body: `seal(Key32 from Argon2id(passphrase NFC, salt), aad("maurus/export/v1", &[header]), postcard(vaults))`.
    - No Secret Key is involved, so an export is portable.
    - The params are validated on decrypt.
  - `mpass export --encrypted FILE` — asks for the export passphrase twice; the file is created with mode 0600 and must not already exist.
  - `mpass export --plaintext FILE` — the user must type `I understand this file is not encrypted`; writes JSON with mode 0600.
  - `mpass passwd` — calls `Session::change_password`.

- [ ] **Step 1: Write the failing tests:**
  - `export_roundtrip`
  - `export_wrong_passphrase_fails`
  - `export_tampered_header_fails` — change m in the header; decryption fails.
  - `export_rejects_weak_params`
  - `e2e_export_refuses_existing_file`
  - `e2e_plaintext_export_requires_phrase`
  - `e2e_passwd_then_unlock`
- [ ] **Step 2:** Run the tests. Expected: FAIL.
- [ ] **Step 3:** Implement the items listed under Interfaces.
- [ ] **Step 4:** Run the tests. Expected: PASS.
- [ ] **Step 5:** Commit `feat: change password and encrypted export`.

### Task 14: Clipboard with auto-clear

**Files:**
- Create: `crates/mpass/src/clipboard.rs`
- Modify: `cli.rs` — add `get ITEM [FIELD] --copy`, `totp ITEM --copy`, `gen --copy`, and the hidden `__clip-serve` subcommand.

**Interfaces:**
- Produces:
  - `pub fn copy_with_autoclear(secret: &Zeroizing<String>, timeout: Duration) -> Result<(), CliError>`
    - Spawns `current_exe() __clip-serve <secs>` detached (`setsid`), with stdin piped.
    - Writes the secret into the pipe, then closes it. The secret never goes in argv.
    - Returns once the helper confirms over its stdout that the clipboard is set. On a helper error it returns `CliError::NoClipboard`.
  - `__clip-serve`:
    1. Calls `harden_process`.
    2. Reads the secret from stdin.
    3. Sets the clipboard with `arboard` using `.exclude_from_history()`.
    4. Waits/serves until the timeout, then clears the clipboard only if the current contents still equal the secret.
    5. Zeroizes and exits.
  - `FIELD` ∈ `password` (default), `username`, `totp`, `url`, or a custom field name.

- [ ] **Step 1: Write the failing tests:**
  - `copy_without_display_does_not_print_secret` — run `mpass get X --copy` with `WAYLAND_DISPLAY` and `DISPLAY` unset; exit 3; stdout and stderr do not contain the password.
  - `clip_serve_reads_secret_from_stdin_not_args` — inspect the spawned command's args.
  - `autoclear_clears_after_timeout` — gated on `#[ignore]` unless `MPASS_TEST_X11=1`. CI runs it under `xvfb-run` with a 2-second timeout and asserts the clipboard is empty afterwards.
- [ ] **Step 2:** Run the tests. Expected: FAIL.
- [ ] **Step 3:** Implement the items listed under Interfaces.
- [ ] **Step 4:** Run the tests. Expected: PASS. CI gets an `xvfb` job for the ignored test.
- [ ] **Step 5:** Commit `feat(cli): clipboard copy with auto-clear`.

### Task 15: Phase 1 security pass and README

**Files:**
- Create: `README.md` — install, quick start, Secret Key explanation, threat model summary.

- [ ] **Step 1:** Run the full suite and lints: `cargo test --workspace --all-features && cargo clippy --all-targets -- -D warnings && cargo deny check`. Expected: all green.
- [ ] **Step 2:** Dispatch a whole-branch security review: two fresh agents read the full diff against the spec, one with the spec's §7, one with §3 and §9. Fix every finding, with each fix its own reviewed commit.
- [ ] **Step 3:** Commit the README after both reviews.
