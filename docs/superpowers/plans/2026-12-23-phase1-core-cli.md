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
- CLI and system: `clap` 4, `rustix` (prctl/rlimit/mlockall, and the terminal prompts: `rpassword` leaves unwiped copies of the password), `arboard` (with the Wayland data-control feature).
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
- **Unsafe code:** `#![forbid(unsafe_code)]` at the top of every crate's `lib.rs`/`main.rs`. Use `rustix` safe APIs for prctl, rlimit and `mlockall`.
- **Licenses:** dependencies must be permissive only (MIT, Apache-2.0, BSD-2/3, ISC, Zlib, Unicode-3.0, CC0-1.0), enforced by `deny.toml`. Never copy code from Proton (GPL-3).
- **Secret types:** every secret type implements `Zeroize + ZeroizeOnDrop`, and its `Debug` prints `[REDACTED]`. No secret ever appears in errors, logs, argv or env.
- **Errors:** failures that depend on a secret (unlock, decrypt, unwrap, signature primitives) are a single opaque variant and never say which check failed. `Integrity` errors about public log and row data may carry distinct static reasons (Task 7 ruling).
- **Argon2id parameters:**
  - default m = 262144 KiB, t = 3, p = 4;
  - floor m ≥ 65536 KiB, t ≥ 3;
  - ceiling m ≤ 4194304 KiB, t ≤ 20, p ≤ 16.
  - **No insecure parameters exist anywhere** (Task 3 ruling). Tests use `KdfParams::MINIMUM` (m = 65536, t = 3, p = 1, the floor); `argon2`/`blake2` are compiled at opt-level 3 in dev/test so this stays fast. The production binary must never enable `test-util` (a release build with it fails to compile).
- **Master password:** NFC-normalized before the KDF.
- **AAD encoding:** every AAD is built by `aad(label, parts)`, which writes the label and then each part, each prefixed by its length as a u32 big-endian. Labels are exactly:
  - sealing: `maurus/account-keys/v1`, `maurus/vault-meta/v1`, `maurus/item-key/v1`, `maurus/item-content/v1`, `maurus/export/v1`
  - HPKE info and HKDF info: `maurus/vault-key-wrap/v1`, `maurus/vault-key-commit/v1`
  - hashing: `maurus/item-hash/v1`, `maurus/identity-fp/v1`
  - signatures: `maurus/sig/vault-key-grant/v1`, `maurus/sig/vault-log/v1`
- **HKDF:** `prk = HKDF-Extract(salt = secret_key_bytes, ikm = argon2_out)`, then:
  - `kek = Expand(prk, "maurus/kek/v1", 32)`
  - `auth_key = Expand(prk, "maurus/auth/v1", 32)`
  - These two labels and `maurus/export-key/v1` (Task 13) are raw HKDF info strings, not `aad()`-encoded.
- **IDs:** 16 random bytes from the OS RNG (`Id([u8; 16])`), displayed as lowercase hex.
- **Data directory:** `$XDG_DATA_HOME/maurus-pass/` (fallback `~/.local/share/maurus-pass/`).
  - The directory is 0700. The files `vault.db` and `secret-key` are 0600.
  - Refuse to run if permissions are looser, printing the `chmod` fix.
  - `MPASS_DATA_DIR` overrides the location, for tests and multiple profiles. It is not a secret.
- **Clipboard:** auto-clear after 30 s, and only if the clipboard still holds our value. Set with `exclude_from_history`. **Never** fall back to printing a secret when the clipboard is unavailable.
- **CI:** `.github/workflows/ci.yml` runs `cargo fmt --check`, `cargo clippy --locked --all-targets --all-features -- -D warnings`, `cargo test --locked --workspace`, `cargo build --release --locked -p mpass` and `cargo deny --all-features check`. Third-party actions are pinned by full commit SHA.

## Review Focus

1. **Wrong master password, or a wrong Secret Key.** The user sees one message, "Could not unlock: wrong master password or Secret Key", with exit code 2. It never says which one was wrong, never panics, and leaves the files untouched. A `secret-key` file that is **missing or does not parse** (wrong prefix, length or checksum) is different: that is not a secret, so the CLI says so before asking for a password and explains how to restore it (Task 12 review ruling). (Tests: Task 9 `unlock_wrong_password_and_wrong_secret_key_same_error`; Task 12 `e2e_wrong_password`, `e2e_missing_secret_key_file`, `e2e_malformed_secret_key_file`.)
2. **Corrupt or truncated `vault.db` or `secret-key`.** The app fails closed with a clear message and never rewrites or "repairs" the file. (Tests: Task 8 `open_rejects_corrupt_db`; Task 9 `unlock_rejects_malformed_secret_key_file`.)
3. **No TTY**, for example piped stdin or cron. The password prompt refuses with "mpass needs an interactive terminal to read the master password". It never reads the password from stdin. (Test: Task 12 `e2e_no_tty_refuses`.)
4. **No clipboard**, for example over SSH or with no Wayland/X display. `--copy` fails with "No clipboard available; use `mpass show ITEM --reveal`", exit code 3, and the secret is not printed. (`ITEM` is the literal word, so nothing from the vault is echoed.) (Test: Task 14 `copy_without_display_does_not_print_secret`.)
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
  - `pub enum CoreError` as shipped (see `error.rs`): `Locked, Crypto, Integrity(&'static str), NotFound, Ambiguous(Vec<ItemSummary>), Busy, Changed, Io(String), InvalidInput(&'static str), OutOfMemory, IncompleteInit(String), UnsupportedVersion`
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

**Interfaces:** *(shipped API after review; see spec §7.4a)*
- `pub enum EntryBody { KeyVersion{version: u32, commitment: [u8;32]}, Meta{revision: u64, key_version: u32, meta_hash: [u8;32]}, ItemCreate{item_id, revision: u64, key_version: u32, item_hash: [u8;32]}, ItemUpdate{..same..}, ItemDelete{item_id, revision: u64} }`
- `pub struct LogEntry { pub vault_id, pub seq: u64, pub prev_hash: [u8;32], pub body: EntryBody, pub author: AccountId, pub signature: [u8;64] }`
  - `LogEntry::new_signed(prev: Option<&LogEntry>, vault_id, body, author, keys: &AccountKeys) -> LogEntry`
  - `signing_bytes()`, `hash()`, `to_bytes()`, and `from_bytes(&[u8]) -> Result<LogEntry, CoreError>` (strict and canonical)
- `pub fn item_hash(sealed_item_key: &[u8], sealed_content: &[u8]) -> [u8; 32]`
- `pub fn verify_chain(entries, vault_id, lookup: impl Fn(&AccountId) -> Option<PublicIdentity>, may_author: impl Fn(&LogEntry, &LogState) -> bool) -> Result<VerifiedLog, CoreError>`
- `VerifiedLog` getters: `head_hash()`, `len()`, `state()`, `latest_key_version()`, `key_commitments()`, `meta() -> Option<&MetaState>`, `items()`, `item(&ItemId) -> Option<&ItemState>`, `extends(known_len: u64, known_head: &[u8;32]) -> bool`
- `ItemState` getters: `revision()`, `key_version()`, `item_hash()`, `is_deleted()`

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
    - `fn create_secure(&mut self) -> Result<(), CoreError>` — 0700.
    - `fn check_permissions(&mut self) -> Result<(), CoreError>` — dir 0700, files 0600, owned by the current uid; the error carries the `chmod` hint.
    - `fn db_path()`, `fn secret_key_path()`
  - `pub struct Store` — owns a `rusqlite::Connection`.
    - `Store::create(path) -> Result<Store, CoreError>` — fails if the file exists.
    - `Store::open(path) -> Result<Store, CoreError>`
    - Raw row CRUD for each table below, all inside `fn tx<T>(&mut self, f: impl FnOnce(&Tx) -> Result<T, CoreError>) -> Result<T, CoreError>`.
- **Schema** (as shipped; `migrations/0001_init.sql` is authoritative):
  - `meta(key TEXT PK, value BLOB)` — includes `schema_version = 2`.
  - `account(id BLOB PK, kdf_m INT, kdf_t INT, kdf_p INT, salt BLOB, sealed_keys BLOB, x25519_pub BLOB, ed25519_pub BLOB)`
  - `vaults(id BLOB PK, sealed_meta BLOB, current_key_version INT, deleted INT DEFAULT 0)`
  - `vault_key_wraps(vault_id, key_version, member_id, recipient_x25519 BLOB, level INT, commitment BLOB, wrapped BLOB, signer_id BLOB, signature BLOB, PK(vault_id, key_version, member_id))`
  - `items(id BLOB, vault_id BLOB, revision INT, key_version INT, sealed_item_key BLOB, sealed_content BLOB, author_id BLOB, deleted INT DEFAULT 0, PRIMARY KEY (vault_id, id))`
  - `vault_log(vault_id BLOB, seq INT, entry BLOB, PK(vault_id, seq))`
  - `vault_heads(vault_id BLOB PK, len INT, head BLOB)`
- **Connection setup:**
  - `PRAGMA journal_mode = WAL`, `foreign_keys = ON`, `secure_delete = ON`.
  - `busy_timeout` 5000 ms.
  - `SQLITE_BUSY` maps to `CoreError::Busy`.
  - New files are created with explicit mode 0600.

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
- Create: `crates/maurus-core/src/resolve.rs` and `crates/maurus-core/src/session/` (shipped as a module directory)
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
    - Every failure of the derive or unseal step returns `CoreError::Crypto`, which the CLI shows as the single message in Review Focus 1. So does a missing `secret-key` file, which the CLI reports before asking for a password. One that does not parse returns `BadSecretKeyFile`.
  - `fn secret_key(&self) -> Result<SecretKey, CoreError>` — re-reads the file, for the emergency kit.
  - Vault methods:
    - `fn create_vault(&mut self, name: &str) -> Result<VaultId, CoreError>`
      - Generates a vault key at version 1 and wraps it to self.
      - The wrap is signed by self with level Manage (3).
      - Seals the name with `seal_vault_meta`.
    - `fn list_vaults(&mut self) -> Result<Vec<(VaultId, String)>, CoreError>`
    - `fn rename_vault(&mut self, id: VaultId, name: &str) -> Result<(), CoreError>`
    - `fn get_vault(&mut self, id: VaultId) -> Result<StoredVault, CoreError>` — name and metadata revision.
    - `fn delete_vault(&mut self, id: VaultId, seen_revision: u64) -> Result<(), CoreError>` — refuses a non-empty vault, and `Changed` if its metadata changed since the caller looked.
  - Item methods:
    - `fn add_item(&mut self, vault: VaultId, item: &ItemV1) -> Result<ItemId, CoreError>` — writes the item row and a `Create` log entry in one transaction.
    - `fn update_item(&mut self, id: ItemId, seen_revision: u64, item: &ItemV1) -> Result<(), CoreError>` — stores revision + 1 and an `Update` entry. If the stored revision is no longer the one the caller saw: `Changed`, and nothing is written.
    - `fn delete_item(&mut self, id: ItemId, seen_revision: u64) -> Result<(), CoreError>` — same check; tombstone plus a `Delete` entry; the sealed content is overwritten with an empty blob.
    - `fn get_item(&mut self, id: ItemId) -> Result<StoredItem, CoreError>` — the item, its vault and its revision.
    - `fn list_items(&mut self, vault: Option<VaultId>, query: Option<&str>) -> Result<Vec<ItemSummary>, CoreError>`
      - `pub struct ItemSummary { pub id: ItemId, pub vault: VaultId, pub title: String, pub username: Option<String>, pub urls: Vec<String> }` — never the password.
      - The query is a case-insensitive substring match on title, username and urls.
  - `fn change_password(&mut self, old: &SecretString, new: &SecretString) -> Result<PasswordChanged, CoreError>` (shipped API)
    - `PasswordChanged { pub wal_truncated: bool }`. `Ok` means the new password is in effect; `Err` means nothing changed, except if the disk fails during the commit itself.
    - Re-verifies `old`, then reseals the account keys with a new salt in one transaction.
  - `fn resolve_item(&mut self, query: &str) -> Result<ItemId, CoreError>` (in `resolve.rs`). Matches in order:
    1. A hex id prefix of at least 4 characters.
    2. A case-insensitive exact title.
    3. A unique substring.

    If more than one item matches at any step, it returns `Ambiguous` with the matching `ItemSummary`s; the CLI does the formatting.
- **Every read verifies, before any decryption is returned:**
  - the vault log chain (`verify_chain`, with self as the only known author);
  - that the item's latest log entry matches the item row's `revision`, `key_version` and `item_hash(sealed_item_key, sealed_content)`;
  - that the vault-key wrap signature verifies against a signer holding level 3.

  Any failure returns `CoreError::Integrity(..)`.

- [ ] **Step 1: Write the failing tests** in `tests/session.rs`, using `KdfParams::MINIMUM` and a `tempfile` dir:
  - `init_then_unlock`
  - `init_creates_personal_vault`
  - `unlock_wrong_password_and_wrong_secret_key_same_error` — both give `CoreError::Crypto` with identical `Display`.
  - `unlock_rejects_malformed_secret_key_file` — `CoreError::BadSecretKeyFile`, and the file is unchanged.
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
- Create: `crates/maurus-core/src/{generator.rs,totp.rs}`, `crates/maurus-core/data/{eff_large_wordlist.txt,README.md}`
- Modify: root `Cargo.toml` if `totp-rs` needs a feature (keep `zeroize`), `crates/maurus-core/{Cargo.toml,src/lib.rs}`

**Wordlist:** vendor the EFF large wordlist (7776 words, CC-BY 3.0) from a published copy. Cross-check at least two independent published copies and pin the SHA-256 in a test. `data/README.md` records the sources, the hash and the attribution. CC-BY 3.0 covers this data file only; it is a recorded exception, and `deny.toml` stays unchanged because it governs crates.

**Interfaces:**
- `pub struct CharsetOpts { pub length: usize, pub lower: bool, pub upper: bool, pub digits: bool, pub symbols: bool }`; `Default` = 20, all classes on.
- `pub fn generate_password(o: &CharsetOpts) -> Result<Zeroizing<String>, CoreError>`
  - Randomness from `getrandom`, with rejection sampling (no modulo bias).
  - At least one character of each enabled class, reached by redrawing the **whole** password. Never force a class into a position.
  - Length 8..=128. The buffer is pre-sized, and rejected candidates are wiped.
- `pub fn generate_passphrase(words: usize, sep: char) -> Result<Zeroizing<String>, CoreError>` — default 6 words, range 4..=20.
- `pub fn totp_now(secret: &str, now_unix: u64) -> Result<(Zeroizing<String>, u64), CoreError>`
  - Accepts an `otpauth://totp/` URI or raw base32 (case-insensitive; spaces and `=` padding ignored). Returns the code and the seconds remaining.
  - Accepts secrets from 80 bits up, because many sites still issue 80-bit ones. `totp-rs` refuses those by default and has no getters to check a parsed URI, so parse the URI parameters ourselves, validate, then use its `Builder` without the compliance check: secret 10..=128 bytes, digits 6..=8, period 1..=300 (0 would panic), algorithm SHA1/SHA256/SHA512.
  - Every failure is `InvalidInput("invalid TOTP secret")`. It never echoes the input.

- [ ] **Step 1: Write the failing tests:** `wordlist_has_7776_unique_words_and_pinned_hash`; `password_length_and_classes`; `password_rejects_all_classes_off`; `password_rejects_len_7_and_129`; `passphrase_word_count` (separator `|`, because some EFF words contain `-`); `sampler_no_obvious_bias` (the internal sampler, 20000 draws over 10 symbols, each count within 1700..2300); `totp_rfc6238_vector` (SHA1 secret `"12345678901234567890"`, T = 59, 8 digits via URI gives `"94287082"`); `totp_accepts_base32`; `totp_accepts_80_bit_secret`; `totp_rejects_zero_period`; `totp_rejects_garbage` (and the error does not contain the input).
- [ ] **Step 2:** Run the tests. Expected: FAIL.
- [ ] **Step 3:** Implement the items listed under Interfaces.
- [ ] **Step 4:** Run the tests. Expected: PASS.
- [ ] **Step 5:** Commit `feat(core): password/passphrase generator and TOTP`.

### Task 11: Process hygiene and TTY prompt

**Files:**
- Create: `crates/mpass/src/{hygiene.rs,prompt.rs,error.rs}`, `crates/mpass/data/` (common-password list with source, license and SHA-256)
- Modify: `crates/maurus-crypto/src/{error.rs,kdf.rs}`, `crates/maurus-core/src/{error.rs,lib.rs,session/account.rs}`, `crates/maurus-core/tests/session.rs` (tests that expect the old init errors), `crates/mpass/{Cargo.toml,src/main.rs}`

**Interfaces:**
- `CryptoError::OutOfMemory` and `CoreError::OutOfMemory`: an Argon2 allocation failure gets its own error, shown as "not enough memory". It must never appear as a wrong password. It reveals nothing secret: the KDF parameters are public.
- `CoreError::IncompleteInit(String)`: replaces the `Integrity` and `Io` errors that tell the user how to recover from an interrupted `init`. It carries the instructions, never claims tampering, and says to **move files away, never to delete them**.
  - A `vault.db` without an account row counts as incomplete only if it has no vaults, log entries, stored heads, wraps or items. With any of those it is a damaged vault that may hold recoverable data: `Integrity`.
- `maurus-core` re-exports `KdfParams`, `SecretKey`, `SecretString`, `ExposeSecret` and `Zeroizing`, so `mpass` never depends on `maurus-crypto`.
- `pub enum CliError { NoTty, NoClipboard, NoVault, NoSecretKey, NoMatch, Ambiguous, WhichVault, Conflict, Cancelled, UnlockFailed, Harden, Usage, Io, Core(CoreError) }` (see `error.rs` for the contents) with `fn exit_code(&self) -> i32` per the table in Task 12.
  - `UnlockFailed` is built only where `Session::unlock` returns `Crypto`, so a mistyped password is never reported as tampering.
- `pub fn harden_process() -> Result<Vec<&'static str>, CliError>`, called first in `main`; the `Vec` holds warnings:
  - set the umask to 0o077;
  - `rustix::process::set_dumpable_behavior(NotDumpable)` and core limit 0;
  - raise the soft `RLIMIT_MEMLOCK` to the hard limit, then `mlockall(CURRENT | FUTURE)` **only if that limit is unlimited**. With a finite limit lock **nothing** and return the warning `"memory locking is unavailable; secrets may reach swap"`.
  - **Why:** with a finite limit, `FUTURE` makes the 256 MiB Argon2 allocation fail, so every unlock breaks, and `CURRENT` alone can crash the process when the stack grows past the limit (both reproduced with the common 8 MiB default). At startup there are no secrets to lock yet.
  - Failure of the first two items is fatal: `CliError::Harden`. The memory-lock warning is printed by `init` only, not on every command.
- `pub fn prompt_secret(label: &impl Piece) -> Result<SecretString, CliError>` — `/dev/tty`, no echo. If it cannot be opened: `NoTty`, "mpass needs an interactive terminal to read the master password".
- `pub fn prompt_new_password(label: &impl Piece) -> Result<SecretString, CliError>` — asks twice; at least 12 characters; refuses anything on the bundled common list. Used for master passwords **and** export passphrases.
- `pub fn prompt_line(label: &impl Piece) -> Result<Zeroizing<String>, CliError>` — echoes, so it is for non-secret input only.
- `pub fn prompt_notes(label: &impl Piece) -> Result<Zeroizing<String>, CliError>` — several lines, ended by Ctrl-D (Task 12 review ruling: a `.` terminator can occur in pasted text, which then answered the next questions). It echoes, because a long note cannot be typed blind; the prompt says so. After an unfinished line Ctrl-D is needed twice. Refused lines are named only at the end, before a question about closing without them. A hang-up cancels; it never counts as the end of the notes.
- In questions that ask for a choice, Ctrl-D asks again and never picks the default, so one press too many after notes loses nothing. In prompts for a value it cancels. Ctrl-C always cancels.
- `main` returns an `ExitCode` and never calls `process::exit`, so the session closes, the write-ahead log is folded in and secrets are wiped.
- `pub fn print_to_tty(text: &impl Piece) -> Result<(), CliError>` — writes to `/dev/tty`, so a redirected stdout never captures the Secret Key.
- The prompt logic takes a `BufRead + Write` seam for unit tests; the public functions bind it to `/dev/tty`.

- [ ] **Step 1: Write the failing tests:** `harden_makes_process_non_dumpable`; `core_limit_zero`; `new_password_rejects_short`; `new_password_rejects_common` (`"password1234"`); `new_password_rejects_mismatch`; `argon2_allocation_failure_is_out_of_memory` (a child process with a small `RLIMIT_AS`, because overcommit can let a large request succeed); `accountless_db_with_items_is_integrity_not_incomplete`; `unlock_works_with_8_mib_memlock_limit` (a child process, dropped to a non-root user when the test runs as root, with an 8 MiB limit, hardens itself and unlocks a DEFAULT-params vault).
- [ ] **Step 2:** Run the tests. Expected: FAIL.
- [ ] **Step 3:** Implement the items listed under Interfaces.
- [ ] **Step 4:** Run the tests. Expected: PASS.
- [ ] **Step 5:** Commit `feat(cli): process hardening and tty-only prompts`.

### Task 12: CLI — init, unlock, emergency kit, vault and item commands

**Files:**
- Create: `crates/mpass/src/{cli.rs,render.rs,commands/{mod.rs,init.rs,vault.rs,item.rs,gen.rs,totp.rs}}`
- Modify: `crates/mpass/{Cargo.toml,src/main.rs}`
- Test: `crates/mpass/tests/e2e.rs` (uses `expectrl` to drive a real PTY; `MPASS_DATA_DIR` points at a tempdir; `init` uses the normal DEFAULT params; there is no fast-KDF switch)

**Interfaces:**
- Consumes: `Session` (Task 9), generators (Task 10), prompts (Task 11).
- **Commands** (clap derive):
  - `init`, `emergency-kit`
  - `vault list|create NAME|rename VAULT NAME|delete VAULT` — `delete` asks first, like `rm`.
  - `add login|note [--vault V] [--generate]`
  - `list [--vault V] [QUERY]`, `show ITEM [--reveal]`, `edit ITEM [--generate [--copy]]`
  - `rm ITEM` — asks "Delete <id> “<title>” (“<username>”, vault “<vault>”)? [y/N]". The id comes first and the quotes “ ” are escaped inside names, so a hostile title cannot pass for another item.
  - `gen [--length N | --words N] [--no-symbols] [--no-digits] [--no-upper]`
  - `totp ITEM` — the code on stdout; the item and the seconds left on stderr.
- `VAULT` is a name (exact, case-insensitive) or a hex id prefix of at least 4 characters, resolved in the CLI through `Session::list_vaults`. More than one match is an error that lists the candidates.
- **`add` without `--vault`** uses the only vault there is; if there are several, the one called Personal if exactly one is; otherwise `--vault` is required. It names the vault before asking anything.
- **`init` flow:**
  1. `prompt_new_password`, then `Session::init` with `KdfParams::DEFAULT`.
  2. `print_to_tty` the Secret Key with: "Write this down and keep it safe. You need it plus your master password to unlock on a new device. Losing both this key and every device means losing your account."
  3. Ask the user to retype the last group, up to 3 times. If it never matches, **delete nothing**: say the vault is ready but the Secret Key is unconfirmed, and point to `mpass emergency-kit`. Exit 0.
- **Item input:** password, TOTP secret and hidden field values are read with `prompt_secret`, notes with `prompt_notes`. `add` and `edit` then ask "Add a custom field? [y/N]", and for each one its name, whether it is hidden, and its value. `edit` builds each new secret at full size and replaces the old one; it never appends to a secret string. In `edit`, Enter keeps and `-` removes (a title cannot be removed), and each prompt says so. A refused line of notes is named, and closing with lines left out needs a yes.
- **Rendering** (`render.rs`):
  - Every string that came out of a vault, plus every error text, goes through one function that returns the sealed type `Safe`; output and prompt labels accept only `Safe` or literals. It escapes C0/C1 controls (including ESC, CR and backspace), bidi controls, zero-width and blank characters, unusual spaces, private-use characters and noncharacters as `\u{..}`. In notes shown with `--reveal`, newline is kept. If escaping changed a revealed secret, print a line saying so, since the escaped text is not the real value. Task 14 adds the suggestion `mpass get ITEM --copy` to that line. A shared vault can hold hostile titles that rewrite the screen or set the clipboard.
  - Without `--reveal`, `show` prints `••••••••` (fixed length) for the password, TOTP secret, notes and hidden fields, and says only that they exist.
  - `list` prints id prefix, title, username and URLs only.
  - `gen` and `totp ITEM` print their result, because that is what was asked for.
- `--help` notes that item titles given as arguments are visible to other local users in the process list, and that an id prefix avoids that.
- **Exit codes and messages:**

| Code | Errors | Message |
|---|---|---|
| 0 | — | ok (also `--help` and `--version`) |
| 1 | `Usage`, `Cancelled`, `Harden`, `NoVault`, `WhichVault`, `Io` (both), `InvalidInput`, `OutOfMemory`, `Locked`, `UnsupportedVersion`, `BadExport`, `OverLimit`, `BadEntry`, `DiskFull`, `ReadOnly`, `OutcomeUnknown` | the specific reason; `NoVault` names the directory that was searched |
| 2 | `UnlockFailed` | "Could not unlock: wrong master password or Secret Key" |
| 3 | `NoClipboard` | per Review Focus 4 |
| 4 | `Integrity`, and `Core(Crypto)` after unlock | "Vault integrity check failed: <static reason>. The data may be damaged or tampered with. Do not rely on it. Move the whole data directory aside and KEEP it, then restore a backup into an empty one." |
| 5 | `NotFound`, `NoMatch`, `Ambiguous` | with the candidates |
| 6 | `Busy`, `Conflict` (core `Changed`) | "vault is busy, try again", or "the vault is busy; nothing was saved" after a declined retry; `Conflict`: another `mpass` changed the item or vault meanwhile, and nothing was saved or deleted |
| 7 | `IncompleteInit`, a missing or malformed `secret-key` file | its own recovery instructions |
| 8 | `NoTty` | per Review Focus 3 |

  - Clap exits with 2 on a usage error, which would look like a failed unlock. Use `try_parse` and map its errors to 1, and help and version to 0.
  - `NoVault` is returned when neither `vault.db` nor any other vault file exists, before asking for a password. If `vault.db` is missing but `secret-key` or a `vault.db-wal`, `-shm` or `-journal` is present, return `IncompleteInit`: the database may have been moved or lost, so look for a backup first.

- [ ] **Step 1: Write the failing e2e tests:**
  - `e2e_init_then_add_list_show`
  - `e2e_wrong_password` — exit 2, with the exact single message.
  - `e2e_no_tty_refuses` — piped stdin and no controlling tty; exit 8 and the NoTty message.
  - `e2e_usage_error_exits_1`, `e2e_no_vault_says_run_init`
  - `e2e_show_masks_every_secret_without_reveal` — password, TOTP secret, notes and a hidden field are all absent from the output.
  - `e2e_hostile_title_is_escaped` — a title with an ESC sequence, CR and U+202E, created through `Session` because a terminal will not pass a raw CR; the raw bytes never appear in `list`, `show`, `rm` or the ambiguous-match output.
  - `e2e_rm_requires_confirmation`
  - `e2e_secret_never_in_argv` — no command has a flag that takes a secret.
  - `e2e_init_unconfirmed_key_keeps_everything` — three wrong confirmations; the vault still unlocks, and an unrelated file already in the data directory survives.
  - `e2e_secret_key_not_on_stdout` — `init` with stdout redirected to a file; the file does not contain the key.
  - `e2e_emergency_kit`, `e2e_edit`, `e2e_vault_rename_and_delete`, `e2e_gen`, `e2e_totp`
  - `e2e_incomplete_init_message` — exit 7, and the text does not mention tampering.
- [ ] **Step 2:** Run `cargo test -p mpass`. Expected: FAIL.
- [ ] **Step 3:** Implement the commands listed under Interfaces.
- [ ] **Step 4:** Run the tests. Expected: PASS.
- [ ] **Step 5:** Commit `feat(cli): init, vault and item commands`.

### Task 13: Change password and export

**Files:**
- Create: `crates/maurus-core/src/export.rs`, `crates/mpass/src/commands/{passwd.rs,export.rs}`, `tools/vectors/export.py`
- Modify: `crates/maurus-crypto/src/{kdf.rs,lib.rs}`, `crates/maurus-core/src/{lib.rs,session/account.rs}` (a crate-private "is this the master password" check over `open_account`), `crates/mpass/src/cli.rs`

**Interfaces:**
- `maurus-crypto`: `pub fn derive_export_key(passphrase: &SecretString, salt: &Salt, params: &KdfParams) -> Result<Key32, CryptoError>`
  - Same validation, NFC normalization, Argon2id and wiping as `derive`. Then `HKDF-Extract(salt = none, ikm = argon2_out)` and `Expand("maurus/export-key/v1", 32)`. No Secret Key is involved, so an export is portable.
- `pub fn export_encrypted(s: &mut Session, passphrase: &SecretString) -> Result<Vec<u8>, CoreError>`
  - Always uses `KdfParams::DEFAULT` and a fresh salt.
  - Refuses an empty passphrase, and refuses the current master password (checked by trying to open the account with it). The export file has no Secret Key protection, so reuse would let anyone holding the file guess the master password offline.
- `pub fn decrypt_export(bytes: &[u8], passphrase: &SecretString) -> Result<Vec<(String, Vec<ItemV1>)>, CoreError>`
- **Format:** header `b"MPASSEXP"`, `u16 BE` version 1, then m, t, p as `u32 BE`, then the 16-byte salt. Body `seal(key, aad("maurus/export/v1", &[header]), postcard(vaults))`. Params are validated on decrypt.
- **Buffers:** serialize into an exactly pre-sized `Zeroizing` buffer, as `encode_item` does. Plaintext JSON is written the same way or field by field. Never use a growing serializer: it leaves unwiped copies of every secret.
- `mpass export --encrypted FILE` — passphrase through `prompt_new_password`.
- `mpass export --plaintext FILE` — the user must type `I understand this file is not encrypted`.
- Both exports create the file with `create_new`, mode 0600 and no symlink following. An existing file is refused, never overwritten.
- `mpass passwd` — unlocks with the old password (a wrong one is `UnlockFailed`), then `prompt_new_password`, then `Session::change_password`:
  - `Ok`: "Your new master password is now in effect." If `wal_truncated` is false, add that old key material may remain on disk until the next change.
  - `Io`: "The disk failed during the change. Keep BOTH passwords and check which one unlocks."
  - `Busy`: "Nothing changed. Your old password is still valid. Try again."
  - Any other error: "This command changed nothing." followed by the reason. For `Integrity` or `Crypto`, add that the account may have been changed elsewhere, for example by another `mpass passwd`.
- **Import:** Task 15 adds `mpass import FILE`. The documented full backup, which keeps the same account, is a copy of the **whole data directory** made while `mpass` is not running, restored into an empty directory. Copying only `vault.db` and `secret-key` can lose changes still in `vault.db-wal`, and restoring next to a leftover `-wal` can apply the wrong ones. Such a copy holds the Secret Key, so only the master password protects it. `export --help` and the README say all of this.

- [ ] **Step 1: Write the failing tests:** `export_roundtrip`; `export_wrong_passphrase_fails`; `export_tampered_header_fails`; `export_rejects_weak_params`; `export_refuses_empty_passphrase`; `export_refuses_master_password`; `export_test_vector` (a fixed export file and passphrase, produced by `tools/vectors/export.py`, decrypts to known items); `derive_export_key_test_vector`; `e2e_export_refuses_existing_file_and_symlink` (both modes); `e2e_plaintext_export_requires_phrase`; `e2e_passwd_then_unlock`; `e2e_passwd_busy_says_nothing_changed`.
- [ ] **Step 2:** Run the tests. Expected: FAIL.
- [ ] **Step 3:** Implement the items listed under Interfaces.
- [ ] **Step 4:** Run the tests. Expected: PASS.
- [ ] **Step 5:** Commit `feat: change password and encrypted export`.

### Task 14: Clipboard with auto-clear

**Files:**
- Create: `crates/mpass/src/clipboard.rs`
- Modify: root `Cargo.toml` and `crates/mpass/Cargo.toml` (`arboard`, rustix `stdio`). `cli.rs` — add `get ITEM [FIELD] --copy`, `totp ITEM --copy`, `gen --copy`, and the hidden `__clip-serve` subcommand. `deny.toml` — limit `[graph] targets` to `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu`, so Windows-only crates of `arboard` are not checked. Do not widen the license list. `.github/workflows/ci.yml` — the `xvfb` job.

**Interfaces:**
- `pub fn copy_with_autoclear(secret: &Zeroizing<String>, timeout: Duration) -> Result<(), CliError>`
  - Spawns `current_exe() __clip-serve <secs>` with stdin and stdout piped and stderr null, writes the secret into the pipe and closes it. The secret never goes in argv or env.
  - Returns once the helper confirms over its stdout that the clipboard is set. On a helper error it returns `CliError::NoClipboard`.
- `__clip-serve`:
  1. Calls `rustix::process::setsid` itself (`Command::setsid` is unstable and `pre_exec` is unsafe), then `harden_process`.
  2. Reads the secret from stdin into a wiped buffer.
  3. Sets the clipboard with `arboard` using `.exclude_from_history()`, confirms, then points its stdout at `/dev/null` (rustix `stdio` feature), so the parent's pipe closes.
  4. Serves until the timeout, then clears the clipboard only if it still holds the secret.
  5. Wipes and exits.
- `FIELD` ∈ `password` (default), `username`, `totp`, `url`, or a custom field name. `totp` copies the current **code**, never the stored secret.
- `get` without `--copy` prints nothing secret: it exits 1 and says to use `--copy` or `mpass show ITEM --reveal`.

- [ ] **Step 1: Write the failing tests:**
  - `copy_without_display_does_not_print_secret` — `WAYLAND_DISPLAY` and `DISPLAY` unset; exit 3; stdout and stderr do not contain the password.
  - `get_without_copy_prints_no_secret`
  - `get_totp_copies_code_not_secret`
  - `clip_serve_reads_secret_from_stdin_not_args` — inspect the spawned command's args and env.
  - `autoclear_clears_after_timeout` and `autoclear_keeps_newer_contents` — `#[ignore]` unless `MPASS_TEST_X11=1`. CI runs them under `xvfb-run` with a 2-second timeout.
- [ ] **Step 2:** Run the tests. Expected: FAIL.
- [ ] **Step 3:** Implement the items listed under Interfaces.
- [ ] **Step 4:** Run the tests. Expected: PASS. CI gets an `xvfb` job for the ignored tests.
- [ ] **Step 5:** Commit `feat(cli): clipboard copy with auto-clear`.

### Task 15: Import an encrypted export

*(Added on the user's request, 2026-12-24. Revised after two reviews.)*

The author of the file is **not trusted**: they know its passphrase, so decrypting it proves nothing about its contents.

**Files:**
- Create: `crates/mpass/src/commands/import.rs`, `crates/maurus-core/src/import.rs`
- Modify: `crates/maurus-core/src/{export.rs,error.rs,lib.rs,model.rs,session/items.rs,session/vaults.rs,session/verify.rs}`, `crates/mpass/src/{cli.rs,error.rs,commands/mod.rs,commands/export.rs,commands/item.rs}`, `crates/mpass/tests/e2e.rs`, `SECURITY.md`

**Limits** (constants in `export.rs`, enforced by export **and** import):
- File 64 MiB; 1,000 vaults; 100,000 items in total; per item 200 custom fields and 100 web addresses; 1,000,000 fields and addresses together in the file. An item is also bound by the existing 1 MiB limit.
- Import enforces them **while decoding**: counts are checked before elements are built, through a counting pass or a bounded deserializer. An empty note takes 4 bytes in the file and 168 in memory, so a limit on the file size alone does not bound memory. Target: decoding any file within the limits stays under 512 MiB above the KDF's own memory; a test measures it.
- `export --encrypted` refuses, before writing anything, a vault set that import would refuse, names the limit and, if one item is the cause, the item (label, escaped), and points to the backup of the data directory. `--plaintext` has no such limit.
- `add` and `edit` enforce the two limits per item, so nothing new can be stored that cannot be exported. An item stored earlier that is over a limit can still be edited, as long as the edit does not add to that count.

**Interfaces:**
- `pub fn inspect_export(header: &[u8]) -> ExportKind` with `Encrypted | Plaintext | NotAnExport | NewerVersion | BadParameters`. It reads public bytes only and needs no passphrase.
- `pub struct Export` — made only by `decrypt_export`, so holding one proves that the limits were checked. Read access through `vaults()`: name and items. Existing callers and tests change accordingly.
- `decrypt_export(bytes, passphrase) -> Result<Export, CoreError>` accepts each of m, t and p only from the floor up to `KdfParams::DEFAULT`. Exports are always written with `DEFAULT`. Out of range or a newer format version: `CoreError::BadExport(ExportKind)`, before any derivation. A wrong passphrase or damage stays `Crypto`.
- `pub fn check_item(item: &ItemV1) -> Result<(), CoreError>` in `model.rs`, called by `add_item`, `update_item` and import; the CLI prompts keep their friendlier messages:
  - the title is not empty after trimming, and custom field names are not empty;
  - no `\n` or `\r` (only these count as line breaks) in title, username, password, web addresses, field names and field values. Notes may have them;
  - a TOTP secret, if present, is one that `totp_now` accepts;
  - the limits per item. `update_item` skips a limit the stored item already exceeds, if the count does not grow.
  - Apart from the limits, it must never refuse an item that an earlier `mpass` could store through its prompts. Hostile but storable text (escape codes, bidi, U+2028) is **accepted** and escaped on output, as always.
  - Shipped tests that store items the prompts would refuse change: `HOSTILE` in `tests/e2e.rs` loses its CR and gets a TOTP secret that is hostile but valid, `otpauth://totp/<hostile text>?secret=…` (CR escaping stays covered in `render`; a unit test keeps an invalid hostile TOTP secret going through the output path), and the TOTP secret of `login()` in `model.rs` becomes valid.
- **Errors:** `CoreError::OverLimit(&'static str)` names the limit when a total is exceeded, or a limit is found while decoding; `BadEntry` where the item is known. Neither is ever shown as a wrong passphrase, and `export` checks the limits before asking for its passphrase (its prompt loop takes `InvalidInput` for a bad passphrase). All new variants exit with 1. `Display` and `Debug` of `BadEntry` leave out the title, which the file's author chose; the CLI adds it, shortened and escaped. When `item` is `None`, `title` is the vault's name.
- The limits per item live in a function of their own that `update_item` calls with the old and new counts.
- `Session::plan_import(&mut self, export: Export) -> Result<ImportPlan, CoreError>`
  - Validates every vault name and item. One bad entry refuses the whole file: `CoreError::BadEntry { vault: usize, item: Option<usize>, title: String, reason: &'static str }`. The CLI shows the positions and the shortened, escaped title, never another value.
  - Decides the names. `ImportPlan` gives read access to `vaults()` (`exported_name`, `new_name`, `fills_existing`, `items`) and `clashes()` (`count`, up to five example titles, `complete: bool`).
  - Remembers the state it was made for: the ids, names and heads of all vaults.
  - **Clashes:** an imported title that equals an existing one or is contained in it, ignoring case, as `resolve` compares. The other direction does no harm: an exact title wins. Imported titles longer than the longest existing one are skipped, and the shortest are compared first. The work is bounded by a fixed budget (total bytes compared); when it runs out, `complete` is false and the question says that not all titles were compared.
- `Session::import(&mut self, plan: &ImportPlan) -> Result<(), CoreError>`
  - One write transaction, all or nothing. If the remembered state no longer holds, `Changed`, and nothing is written.
  - Existing vaults are verified once. Each new log is appended as a batch with one verification at the end. Nothing may be quadratic, in items or in vaults, in `plan_import` either.
  - Items get new ids and start at revision 1.

**Names:**
- Each exported vault becomes a new vault, with one exception: if the account holds no live items at all, an exported vault may fill the empty existing vault of the same name (the `Personal` that `init` just made). Each empty vault is filled at most once. A vault whose items were all deleted counts as empty. Phase 4 must never fill a shared vault this way.
- If the account already holds live items, **every** imported vault is called "<name> (imported)", so that nothing imported looks like the user's own, and no imported vault can become the default one for `add`. (In an account without live items an imported `Personal` can become the default, which is wanted when restoring.)
- Names must be unique, ignoring case, among existing vaults and within the file: next come "(imported 2)", "(imported 3)", with a counter per name. Shortening to the length limit cuts the original name at a character boundary, trims trailing spaces, and checks uniqueness again.

**`mpass import FILE`:**
1. Open with `O_NONBLOCK`, `fstat` that it is a regular file (a symlink to one is fine; a FIFO or device is refused), and read at most the limit plus one byte into a wiped buffer. `inspect_export` gives each kind its own message, before any password: not an `mpass` export; a plaintext export, which cannot be imported; made by a newer version; not genuine; larger than any `mpass` export can be.
2. Unlock, then ask for the export's passphrase (once, no strength rule). A wrong passphrase or a damaged file gives one message, exit 1: "Could not open the export: wrong passphrase, or the file is damaged."
3. Show the plan: at most 20 vaults with shortened names and item counts, then totals. Then:
   - "Whoever made this file chose everything in it. Import only files you made or trust."
   - If there are clashes, say how many and name up to five, shortened and escaped: `mpass get bank` would find an imported "bank" before your own "Bank of Mars".
   - "Import? [y/N]"
4. After success, say what was imported and where. Remind the user that the file still holds everything, and that importing it again makes a second copy.
- An export without vaults says that there is nothing to import, exit 0. Empty vaults are imported as empty vaults.
- Every failure or cancel after unlocking says that nothing was imported, except any `Io` from `Session::import`: "The disk failed during the import. It may or may not have been saved: check `mpass list` before trying again." `Busy` offers to try again. `Changed` says that the vault changed meanwhile, and to run the import again.
- `export` texts, `--help` and SECURITY.md no longer say that the file cannot be read back. Restoring on a new computer: `mpass init`, then `mpass import FILE`. That is a new account with a new Secret Key. The full backup of the data directory stays the way to keep the same account.
- SECURITY.md: vault names, titles and usernames are not wiped after decoding, unlike passwords and notes. Also one line on the clipboard: a value copied again in the second after it was cleared may be cleared at once.
- Importing from other password managers stays in Phase 3.

- [ ] **Step 1: Write the failing tests:**
  - `import_roundtrip` — export, import into a fresh account, export again: the same vaults and items, compared without regard to order, allowing for an extra empty `Personal`.
  - `import_fills_empty_personal_once` (with "Personal" and "personal" in the file); `import_marks_every_vault_when_items_exist`; `import_never_changes_an_existing_vault`; `imported_personal_is_not_the_default_vault`
  - `import_names_are_unique` (the file holds "X" and "X (imported)"; long multi-byte names); `import_twice_makes_a_second_copy`
  - `import_is_all_or_nothing` (a bad last item; a failure injected halfway); `import_refuses_a_stale_plan`
  - `import_limits_hold_while_decoding` (tiny vaults, items, fields and addresses, one element over each limit; bounded memory); `whatever_export_writes_can_be_imported` (at each limit; one above is refused by export)
  - `import_work_is_linear` (count verifications for 5,000 items, and for 1,000 vaults of the same name); `imported_logs_verify_afresh`
  - `check_item_accepts_all_the_prompts_accept`; `decrypt_export_refuses_parameters_above_default` (each of m, t, p); `inspect_export_tells_kinds_apart`
  - `e2e_export_then_import_on_a_new_account`; `e2e_import_wrong_passphrase`; `e2e_import_declined_changes_nothing`; `e2e_import_warns_about_clashing_titles`; `e2e_import_escapes_hostile_names`; `e2e_import_refuses_fifo_and_plaintext`; `e2e_import_disk_failure_text` (or a unit test of the message); `e2e_import_shows_at_most_20_vaults`; `e2e_import_without_vaults` and with empty ones; `e2e_import_retries_when_busy`; `e2e_import_refuses_a_file_over_the_limit`
  - `clash_search_is_bounded` (many long titles; `complete` is false); `add_and_edit_enforce_the_item_limits` (including an older item over a limit that can still be edited)
- [ ] **Step 2:** Run the tests. Expected: FAIL.
- [ ] **Step 3:** Implement the items listed under Interfaces.
- [ ] **Step 4:** Run the tests. Expected: PASS.
- [ ] **Step 5:** Commit `feat: import an encrypted export`.

### Task 16: Phase 1 security pass and README

**Files:**
- Create: `README.md` — install, quick start, Secret Key explanation, backups, threat model summary.
- Modify: `SECURITY.md` — it still says the protections are not built; describe what shipped and its known limits.
- Test: `crates/maurus-core/src/store.rs` — `schema_is_pinned`, a golden test of the `sqlite_schema` rows. An accidental edit to the migration would otherwise make every existing vault fail to open.

- [ ] **Step 1:** Write `schema_is_pinned`, README and SECURITY.md.
- [ ] **Step 2:** Run the full suite and lints: `cargo test --locked --workspace --all-features && cargo clippy --locked --all-targets --all-features -- -D warnings && cargo deny --all-features check && cargo build --release --locked -p mpass`. Expected: all green.
- [ ] **Step 3:** Commit after both reviews.
- [ ] **Step 4:** Whole-branch review: two fresh agents read the full diff against the spec, one with the spec's §7, one with §3 and §9. They also triage the deferred minors in the ledger. Fix every finding, with each fix its own reviewed commit.
