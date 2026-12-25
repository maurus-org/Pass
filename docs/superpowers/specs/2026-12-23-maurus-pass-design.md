# Maurus Pass — Design

Date: 2026-12-23
Status: Approved 2026-12-23

## 1. Intent

Maurus Pass is the organization's own password manager. Each org runs its own
server (this is custom software for our org, not a multi-tenant SaaS). People
in the org share credentials through vaults, with access controlled by roles
and permissions modelled on a Discord server: an org has members, members hold
roles, roles carry permissions, and vaults are granted to roles or to
individual members.

**Security comes first.** When safety and user experience conflict, safety
wins and the UX cost is written down. Proton Pass is the reference for how it
should work.

## 2. Phases

Each phase gets its own design pass before it is built. This document fully
specifies **Phase 1**. It also pins the cryptography and data model that
Phases 4 and 5 depend on, so that Phase 1 data never needs a breaking
migration.

| Phase | Deliverable | Repo |
|---|---|---|
| 1 | Rust core and the `mpass` terminal app, local-only on Linux | `maurus-org/Pass` |
| 2 | Desktop GUI on top of the core | `maurus-org/Pass` |
| 3 | Extras: autofill/autocomplete, import from other managers, etc. | `maurus-org/Pass` |
| 4 | Self-hosted sync server with orgs, roles, permissions and sharing | new repo (user creates it) |
| 5 | Android client (core through UniFFI, Android Autofill service) | new repo (user creates it) |

## 3. Goals, non-goals, anti-goals

**Goals**
- End-to-end encryption: the server stores only ciphertext. A full dump of
  the server database plus its disk reveals no secret, and no item title or
  username either.
- One Rust crypto/core library shared by CLI, GUI, server-side validation
  and Android, so the crypto is written and reviewed once.
- Org/role/permission model baked into the data format from day one.
- Every commit reviewed by two independent reviewer agents before it lands.

**Non-goals (for now)**
- Multi-tenant hosting of many orgs on one server.
- Account recovery after a forgotten master password (see §7.6).
- Windows and macOS clients.
- A browser extension (Phase 3 decides whether "autocomplete" means one).

**Anti-goals: these make it a failure even if it "works"**
- Any home-made cryptographic primitive or construction where a standard
  exists.
- Secrets in logs, in process arguments, in environment variables, in swap
  where avoidable, in core dumps, or left on the clipboard.
- A server that can read vault contents, or that can silently grant itself
  or anyone else access.
- Copying GPL code from Proton into this repo. Proton's
  `proton-pass-common` is GPL-3: we study its design, we do not copy it.

## 4. Constraints

- Language: Rust (stable). Linux first.
- Only well-reviewed crypto crates (RustCrypto, dalek, `hpke`, `argon2`).
- `#![forbid(unsafe_code)]` everywhere. Memory locking and core-dump
  prevention use the safe wrappers in `rustix`.
- All on-disk and on-wire formats are versioned and covered by fixed test
  vectors.
- Licensing of dependencies: permissive only (MIT, Apache-2.0, BSD, ISC,
  Zlib, Unicode, CC0). Enforced with `cargo-deny`.

## 5. Approaches considered

### 5.1 Crypto primitives
1. **OpenPGP keys, as Proton does.** Proton wraps vault keys to users' PGP
   address keys. That is proven, but OpenPGP is a large, complex format with a
   long history of parser bugs. Proton uses it because their email product
   already did.
2. **Modern fixed primitives (chosen).** X25519 / Ed25519 identity keys, HPKE
   (RFC 9180) to wrap vault keys to members, XChaCha20-Poly1305 for symmetric
   encryption, Argon2id for the password. The attack surface is small, each
   choice is fixed with no algorithm negotiation, and the Rust implementations
   are mature.
3. **`age` format.** Clean, but designed for files. It has no notion of key
   versions, signatures or associated data, so we would end up building our
   own layer on top anyway.

### 5.2 Local storage
1. **One encrypted file rewritten on every change.** Simple, but it scales
   badly and does not fit sync.
2. **SQLite holding only ciphertext blobs plus opaque IDs (chosen).** The same
   shape as the server's tables, so sync becomes moving rows. Atomic writes
   come from SQLite.

### 5.3 Repo layout
A Cargo workspace in `maurus-org/Pass` holds the crypto, core and CLI crates
(chosen). The server and Android repos depend on these crates through a
pinned git dependency. Splitting the crypto into its own crate keeps the most
security-critical code small and reviewable in isolation.

## 6. Architecture (Phase 1)

```
maurus-org/Pass
├── crates/
│   ├── maurus-crypto   # primitives + key hierarchy. Small, no I/O.
│   ├── maurus-core     # data model, vault/item ops, local store (SQLite),
│   │                   # password generator, TOTP, access levels
│   └── mpass           # terminal app (clap)
├── docs/
└── deny.toml, rust-toolchain.toml, CI workflows
```

- **`maurus-crypto`** exposes typed keys (`SecretKey`, `AccountKeys`,
  `VaultKey`, `ItemKey`), `seal`/`open` with mandatory associated
  data, and signing. It has no I/O and no serde of secrets except through
  explicit export functions. Every secret type is `Zeroize` + `ZeroizeOnDrop`,
  and its `Debug` prints `[REDACTED]`.
- **`maurus-core`** contains the item schema, the vault operations, the store
  and the authorization checks on log entries. Roles and org permissions are
  added in Phase 4. Phase 2 (GUI) and Phase 4 (server) call this crate, which
  re-exports the few crypto types they need. They never call the crypto crate
  directly.
- **`mpass`** handles terminal I/O and nothing else.

## 7. Cryptography and key hierarchy

### 7.1 Master password → keys
- Argon2id, random 16-byte salt per account. Default parameters: m = 256 MiB,
  t = 3, p = 4. They are stored with the account, and `mpass` only ever raises them. A
  hard floor (m ≥ 64 MiB, t ≥ 3) and ceiling (m ≤ 4 GiB, t ≤ 20, p ≤ 16) are
  enforced on read, so a tampered file can neither downgrade them nor lock
  the app up.
- **Secret Key (user decision, 2026-12-23).** Each account also has a random
  128-bit **Secret Key**, generated at `mpass init` and stored only on the
  user's devices, never on the server. It is mixed into the derivation:
  `prk = HKDF-Extract(salt = secret_key, ikm = argon2id_output)`, and `kek`
  and `auth_key` are expanded from `prk`. Without the Secret Key, a server
  dump gives an attacker nothing to guess passwords against.
  - Encoding: a human-copyable form such as `M1-XXXXXX-XXXXX-...` (version
    prefix plus Crockford base32 with a checksum), so typos are caught.
  - Device storage: a separate file `secret-key` (mode 0600) next to the
    database, outside it. Using the OS keyring is a later option.
  - Emergency kit: `mpass init` shows the Secret Key once, asks the user to
    re-type part of it to confirm they saved it. `mpass emergency-kit` shows it
    again after unlock. Both write to the terminal only, never to a redirected
    output. A printable kit comes with the GUI (Phase 2).
  - Adding a device (Phase 4) requires typing the Secret Key or scanning it
    from an existing device.
  - Losing the Secret Key *and* every device means losing the account. That
    is an accepted cost.
  - Local threat note: a thief of the whole disk gets the Secret Key file
    too, so locally the master password (with Argon2) remains the barrier.
    The Secret Key protects against server-side dumps.
- The Argon2id output (32 bytes) goes through HKDF-SHA256 into two
  independent keys:
  - `kek`: encrypts the account private keys locally.
  - `auth_key`: reserved for server login in Phase 4. It never encrypts
    anything, and the server never sees `kek`.

### 7.2 Account identity
- Each user has an X25519 key pair (to receive vault keys) and an Ed25519 key
  pair (to sign), both generated at `mpass init`.
- The private keys are stored sealed with `kek` (XChaCha20-Poly1305, random
  24-byte nonce, AAD = `"maurus/account-keys/v1" | account_id`).

### 7.3 Vault keys
- Each vault key is 32 random bytes and carries a **version number**. A
  rotation adds a new version, and old versions are kept to read old items.
- A vault key is wrapped *per member*: HPKE base mode
  (DHKEM-X25519-HKDF-SHA256, HKDF-SHA256, ChaCha20-Poly1305) to the member's
  X25519 public key. The `info` field is
  `aad("maurus/vault-key-wrap/v1", [vault_id, member_id, key_version])`, the
  HPKE AAD is empty, and a wrap is stored as
  `encapsulated_key (32 bytes) || ciphertext`.
- Each vault key has a public **commitment**:
  `HKDF-SHA256(salt = none, ikm = vault_key, info = aad("maurus/vault-key-commit/v1", [vault_id, key_version]))`,
  32 bytes. It is one-way, so publishing it reveals nothing about the key.
- Every wrapping is signed by the granter's Ed25519 key with label
  `maurus/sig/vault-key-grant/v1` over the parts, in order:
  `vault_id, key_version, member_id, recipient_x25519, grant_level, commitment, wrapped_key`.
  (Throughout this spec, `|` in a signed or AAD message means the
  length-prefixed `aad()` encoding, never raw concatenation. Integers are
  big-endian and fixed-width: `key_version` is a u32 (4 bytes), revisions and
  sequence numbers are u64 (8 bytes), and `grant_level` is 1 byte.) Clients reject
  unsigned wrappings, or wrappings whose signer did not hold Manage on that
  vault at that time.
- On unwrap, the client recomputes the commitment and compares it, in
  constant time, with the one in the verified grant. **Clients also require a
  single commitment per (vault, key_version)**: the vault log records it once,
  signed by whoever created or rotated the key, and any grant with a different
  commitment is rejected. Without this rule a Manage holder could hand
  different members different keys for the same version. Because
  XChaCha20-Poly1305 does not commit to its key, they could then craft one
  ciphertext that decrypts differently for each member. (Task 5 security
  review.)

### 7.4 Items
- Each item has its own random 32-byte item key, sealed with the vault key
  (AAD = `"maurus/item-key/v1" | vault_id | item_id | vault_key_version`).
- The item content (title, username, password, URLs, notes, TOTP secret,
  custom fields) is serialized with a versioned schema and padded to size
  buckets to hide its length. It is then sealed with the item key
  (AAD = `"maurus/item-content/v1" | vault_id | item_id | revision`).
- The AAD binds each ciphertext to its place. A server or attacker cannot
  move an item between vaults, swap two items, or roll one back to a stale
  revision without detection, as long as the client's own record of the latest
  log head (§7.4a) is intact. That record is not authenticated locally: whoever
  can edit the whole database file can roll back a vault with it (§9a).
- Each item revision is signed by its author's Ed25519 key, through its entry
  in the vault log (§7.4a). Clients reject
  revisions whose author lacked Write at that time. This keeps a compromised
  server from injecting items.

### 7.4a Vault manifests (detecting withheld or deleted items)
Each vault has a signed, hash-chained **vault log**. Every entry is
`{vault_id, seq, prev_hash, body, author}`, signed with label
`maurus/sig/vault-log/v1`; its hash is SHA-256(signing bytes || signature).
Entry 0 has `prev_hash` all zero; each later entry links to the previous hash.
Bodies (tag in brackets):
- [1] `KeyVersion {version, commitment}`. Entry 0 must be version 1. Versions
  run 1, 2, 3, ... with exactly one commitment per version (spec §7.3).
- [2] `Meta {revision, key_version, meta_hash}`. The vault's name and whether
  it is deleted. Revisions start at 1 and step by 1. `meta_hash` is SHA-256 of
  the sealed metadata, whose plaintext is
  `0x01 | deleted (1 byte, 0 or 1) | name (UTF-8)`, concatenated. It is padded
  like item content and sealed with the vault key
  (AAD = `"maurus/vault-meta/v1" | vault_id | key_version`). Deleting a
  vault is therefore a signed Meta revision, and is refused while it has live
  items. The entry does not show the deletion in clear, so readers check it
  after decrypting the metadata.
- [3] `ItemCreate` / [4] `ItemUpdate {item_id, revision, key_version, item_hash}`.
  Revisions start at 1 with Create and step by 1.
  `item_hash = SHA-256(aad("maurus/item-hash/v1", [sealed_item_key, sealed_content]))`,
  which binds **both** ciphertexts. Because the AEAD does not commit to its key,
  without this a malicious author could make one signed revision decrypt
  differently for different members.
- [5] `ItemDelete {item_id, revision}`. Its revision is the previous one + 1, and nothing may follow a delete for that item.

Item and Meta writes must use the **latest** key version, so after a
rotation nothing new is sealed under a key that a removed member still holds.
Reads of older items are unaffected. Authorization is checked per entry
against the log state *before* that entry. In Phase 4 the entries will also
carry a signed anchor into the org log, so authority is evaluated at that
position. Clients verify the chain, store `(len, head)`, and reject any load
that does not extend the stored head. A server that withholds, deletes,
reorders, rolls back or forks entries is detected. A server that freezes a
client on an old head can only be detected by comparing heads across clients
(Phase 4). *(Revised after the Task 7 security review.)*

### 7.5 Trusting other members' public keys (org PKI)
A malicious server could hand a client the wrong public key for a colleague,
and so get vault keys wrapped to itself. To prevent this:
- At org creation, the owner's client generates an **org root signing key**
  (Ed25519). Its fingerprint is what new members verify out-of-band when they
  enrol (shown as words/QR).
- A member's public keys are only trusted once signed by an admin holding the
  `MANAGE_MEMBERS` permission, through a signature chain back to the org root.
  Replacing the keys of an **existing** member also needs a signature by that
  member's old key, or a fresh out-of-band check by every client that would
  wrap a vault key to it. Otherwise one admin could certify their own key under
  a colleague's name. If the old key may be compromised, its signature proves
  nothing, and only the out-of-band check counts.
  Role and permission changes are likewise signed records.
- Clients pin the org root at enrolment and verify every chain locally. The
  server stores and relays these records but cannot forge them.
- **Org log.** Every authorization-bearing record is an entry in one signed,
  hash-chained **org log** `{seq, prev_hash, kind, payload, signer, sig}`.
  That covers members, key certifications, roles (including `position` and
  permissions), member-role assignments, vault grants, vault-key wraps,
  ownership and removals. Permission checks ("did the signer hold X?") are
  evaluated *at the log position* of the entry, not by timestamps. So a
  server cannot backdate a revoked admin's actions or drop a revocation
  without forking the log. Clients compare log heads with each other
  whenever they sync (and show the head hash in the UI), so a forked view is
  detectable. Heads relayed through the server are signed by the reporting
  member. *(My call.)*
- **Mutual verification at enrolment.** An admin creates an invite. The
  admin's client generates a one-time 128-bit invite secret, which reaches the
  invitee out-of-band as a code/QR. The invitee's client returns its public
  keys with an HMAC under that secret, and receives the org root fingerprint
  MACed the same way. The two MACs use different labels, and each covers the org
  id, the invite id, the invitee's keys and the org root key. Each side rejects
  a mismatch. The server never sees the secret, so it cannot substitute either
  key. *(My call.)*
- **Owners and the root key.** "Owner" is a signed log entry. The root key is
  wrapped to every owner, there can be several owners, and the app urges at
  least two, so one forgotten password cannot orphan the org. Ownership
  transfer is a log entry signed by an existing owner. A compromised root
  key is handled by a manual re-root: a new root, signed by the old one if it
  is still available, and every member re-verifies the fingerprint.
  *(My call; details in Phase 4.)*

### 7.5a Devices
A member has **one account identity** (the X25519/Ed25519 pairs). On the
server it is stored sealed with `kek`, so it can be unlocked on each device.
Each device also has its own session/auth credential, so one lost device can
be signed out on its own. If a device is believed compromised, the member
replaces their account keys: a new identity is certified in the org log, and
**every vault key the old identity could open is rotated**, personal vaults
included. Re-wrapping the same vault keys would not help, because whoever holds
the device already has them. Where the member cannot rotate a vault's key
themselves, that vault enters the pending-rotation state (§8.3) until a member
with Manage does it. The UI also recommends changing the passwords
stored in those vaults. *(My call: per-device keys would make revocation
finer, but they multiply the wraps and the complexity.)*

Phase 1 creates the account keys, the vault-key wrap format and the vault log.
The org root, the org log and their formats are designed and built in Phase 4,
before any org data exists.

### 7.6 Recovery
There is no recovery by default: a forgotten master password means that
user's copy of their keys is gone. In the org setting, an admin can re-share
vaults to the user's *new* account. The data survives as long as someone else
still has access. A user's personal vault is lost.

An optional, explicit **org recovery key** (escrow) may be designed in
Phase 4. It is off by default.

### 7.7 Memory and process hygiene
- Secrets live in `Zeroizing`/`secrecy` wrappers and are wiped on drop.
- At startup: `prctl(PR_SET_DUMPABLE, 0)` and `RLIMIT_CORE = 0`, so no core
  dumps and no ptrace by other same-user processes. Memory is locked against swapping
  only when the system's limit is unlimited. With a finite limit, locking future
  allocations would make the 256 MiB Argon2 allocation fail and break unlock,
  and locking only what is already mapped can crash the process when its stack
  grows. In that case nothing is locked, and `mpass init` warns.
- The master password is read from `/dev/tty` with no echo. It is never
  accepted as an argument, never read from an environment variable, and
  never logged.
- Errors never include secret material. Failures that depend on a secret do
  not say *which* check failed. Integrity errors about public data (log entries,
  hashes, rows) do, because that helps the user and reveals nothing.

## 8. Data model (designed for orgs from day one)

```
Org            id, name, root_pubkey
Member         id, org_id, display_name, x25519_pub, ed25519_pub,
               signed_by, status (invited|active|suspended|removed)
Role           id, org_id, name, position (hierarchy, like Discord),
               permissions: bitflags
MemberRole     member_id, role_id                     (signed record)
Vault          id, org_id (nullable = personal), sealed metadata (name, deleted flag),
               current_key_version, deleted
VaultGrant     vault_id, subject (member | role), level (Read|Write|Manage)
VaultKeyWrap   vault_id, key_version, member_id, recipient_x25519, level,
               commitment, hpke_ciphertext, signer_id, signature
Item           id, vault_id, revision, key_version, sealed_item_key,
               sealed_content, author_id, deleted
               (id is unique within its vault; no times are stored,
               because nothing would authenticate them)
VaultLogEntry  vault_id, seq, signed entry (§7.4a); carries the signature for
               every item and metadata change
```

### 8.1 Org-level permissions (bitflags on roles)
`ADMINISTRATOR` (everything), `MANAGE_ORG`, `MANAGE_ROLES`,
`MANAGE_MEMBERS` (invite, suspend, remove, sign keys), `CREATE_VAULTS`,
`VIEW_AUDIT_LOG`.

As in Discord, a member can only manage roles positioned *below* their own
highest role, and can only grant permissions they themselves hold. The owner
is above all roles.

**Open for Phase 4:** assigning someone a role that carries vault grants gives
them those vaults. Unlike Discord, `MANAGE_ROLES` alone should not be a way to
read a vault the assigner cannot open. The proposal is that such an assignment
stays pending until a member with Manage on that vault approves it.

### 8.2 Vault-level access
A vault is granted to a role or to a member, at a level:
- **Read:** view and copy items.
- **Write:** Read, plus create, edit and delete items.
- **Manage:** Write, plus share and unshare the vault and rotate its key.

A member's effective level is the highest of their direct grant and the
grants on their roles.

**Read access is enforced by cryptography**: you hold the vault key or you
do not. **Write and Manage** are enforced by the server *and* checked by
every client through the signatures in §7.4 and §7.5.

### 8.3 Consequences of E2E, written down as accepted UX costs
- **Granting a vault to a role** means wrapping the vault key for every
  current member of that role. When someone later gains the role, their
  access stays *pending* until a client with Manage on that vault comes
  online and wraps the key for them. The server cannot do it, because it
  cannot read the key.
- **Removing someone from a vault or the org** rotates the vault key. Items
  written afterwards use the new key. Until the rotation happens, the vault
  is in a *pending-rotation* state: clients refuse **every** sealed write to
  it (new items, updates and metadata), and the server rejects the removed
  member. Otherwise a password changed in response to the removal could be
  sealed under a key that person still holds. Safety over convenience;
  *(my call)*. The removed person may still have
  copies of what they could already see, so the UI recommends changing those
  passwords once the rotation is done.

### 8.4 Phase 1 and local data
In Phase 1, `mpass init` creates a local account and personal vaults
(`org_id = null`). Joining an org server in Phase 4 enrols the existing
account keys. Personal vaults stay personal unless they are moved.

## 9. Phase 1 — the `mpass` terminal app

```
mpass init                         create account + first vault
mpass emergency-kit                show the Secret Key again, on the terminal only
mpass vault list|create|rename|delete
mpass add login|note [--vault V]   interactive prompts; password can be generated
mpass list [--vault V] [QUERY]     titles/usernames/urls, never passwords
mpass show ITEM [--reveal]         password, TOTP secret, notes and hidden fields masked
                                   unless --reveal
mpass get ITEM [FIELD] --copy      copy to clipboard, auto-clear after 30 s
mpass edit ITEM [--generate [--copy]] | mpass rm ITEM
mpass gen [--length N | --words N] [--no-symbols] ...
mpass totp ITEM [--copy]
mpass export --encrypted FILE      sealed with a separate export passphrase (Argon2id + XChaCha20-Poly1305),
                                   versioned format with test vectors; plaintext export requires
                                   typing a confirmation phrase
mpass import FILE                  load an encrypted export; adds vaults, never changes existing items
mpass passwd                       change master password (re-wraps account keys only)
```

- **Unlock:** every invocation asks for the master password. There is no
  background agent in Phase 1: an agent is a long-lived process holding keys,
  and the extra risk is not justified until the GUI needs it.
- **Clipboard:** Wayland (`wl-copy`/data-control) and X11. The clipboard is
  marked with the password-manager hint MIME type so clipboard managers skip
  it. A detached helper clears it after 30 s, but only if the clipboard still
  holds our value.
- **Search:** decrypts titles in memory after unlock. There is no plaintext
  index on disk.
- **Password generator:** random characters from the OS CSPRNG, or diceware
  passphrases from the EFF wordlist. Defaults: 20 characters / 6 words.
- **Output:** terminal control and text-direction characters in anything read
  from a vault are escaped before it is printed, because a shared vault can
  hold hostile text.
- **Backup:** copy the whole data directory while `mpass` is not running, and
  restore it into an empty one. The copy includes the Secret Key.
- **Data location:** `$XDG_DATA_HOME/maurus-pass/` with mode 0700 and the
  database at 0600. The app refuses to run if permissions are looser.
- **Limit of `mpass passwd`:** it seals the same account keys under the new
  password. Whoever has an older copy of the data directory, which includes the
  Secret Key, and the old password can therefore also open later versions of the
  vault. The help says so and advises making a new backup and then deleting the
  old ones. Replacing the account keys and rotating every vault key (§7.5a) is a
  separate operation, built in Phase 4.

## 9a. Local threat model (Phase 1)
In scope: theft of the disk or of the database file; other users on the same
machine. Out of scope: malware running as the same user. It can replace the
`mpass` binary or log keystrokes, so file-level rollback protection would add
complexity without stopping it. The Argon2 ceiling (§7.1) still prevents a
tampered file from bricking the app.

## 10. Phase 4 decisions pinned now (detail in Phase 4's design)
- **Login:** OPAQUE (`opaque-ke`) with `auth_key`, so the server never
  receives anything equivalent to the password. TOTP/WebAuthn second factor.
- **Server:** axum + PostgreSQL, TLS required, signed audit log of
  membership, role and grant changes.
- **Sync:** each vault log is append-only, and the server accepts an append only
  if it extends the current head (compare-and-swap). A client that loses the
  race fetches and verifies the winning entries, then re-signs its own change as
  a new entry with the next revision. If both changed the same item, the user is
  shown the conflict; nothing is dropped silently.
- **Log anchors:** in an org vault every entry, from the first one, is anchored
  to the org log. A personal vault that moves to an org needs anchors from the
  move onward, and later entries without one are refused. Otherwise a revoked author could
  keep using the old format.

## 11. Engineering process

- **TDD:** tests first for each behaviour. Crypto has fixed test vectors,
  plus negative tests (tampered AAD, wrong key, downgraded parameters,
  swapped items) that must fail closed.
- **Two-agent review on every commit.** The implementer prepares the change.
  Two fresh reviewer agents review the diff independently:
  1. A **security reviewer**: crypto misuse, secret handling, trust
     boundaries, dependency changes.
  2. A **correctness reviewer**: logic, tests, error handling, spec
     conformance.

  Both must approve, and their findings are fixed and re-reviewed, before the
  commit lands. The commit message carries `Reviewed-by:` trailers naming
  both reviews. Safety findings beat UX findings.
- **CI (GitHub Actions):** `cargo fmt --check`, `clippy -D warnings`,
  `cargo test`, a release build and `cargo deny check` (licenses + advisories),
  on every push.
- **Branches:** work on a feature branch, push, and merge to `main` after
  review. Pull requests are opened only when the user asks for them.

## 12. Left to the builder
- Exact crate versions (latest stable at implementation time, audited).
- CLI output formatting and wording.
- Internal module layout within each crate.
- SQLite schema details beyond §8 (indexes, migrations tooling).
- The serialization format for item content (must be versioned and
  deterministic for signing; e.g. a fixed-field binary encoding or canonical
  CBOR).

