-- Schema version 2. The store holds only ciphertext, public keys, hashes and
-- ids. Sealed columns are opaque here; the session verifies everything it reads.
--
-- Opening a database compares its schema, text for text, with what this file
-- creates. So a released migration is never edited, not even its comments
-- inside a CREATE statement: a change is a new migration. Version 1 was never
-- released, so there is no migration from it.
--
-- STRICT rejects values of the wrong type. The CHECKs pin the width of every id,
-- key, hash and signature, and the range of every integer.

-- "MPS1". Marks the file as a Maurus Pass database.
PRAGMA application_id = 1297109809;

CREATE TABLE meta (
    key   TEXT NOT NULL PRIMARY KEY,
    value BLOB NOT NULL
) STRICT;

-- schema_version = 2, as a u32 big-endian.
INSERT INTO meta (key, value) VALUES ('schema_version', x'00000002');

CREATE TABLE account (
    id          BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16),
    kdf_m       INT  NOT NULL CHECK (kdf_m BETWEEN 0 AND 4294967295),
    kdf_t       INT  NOT NULL CHECK (kdf_t BETWEEN 0 AND 4294967295),
    kdf_p       INT  NOT NULL CHECK (kdf_p BETWEEN 0 AND 4294967295),
    salt        BLOB NOT NULL CHECK (length(salt) = 16),
    sealed_keys BLOB NOT NULL,
    x25519_pub  BLOB NOT NULL CHECK (length(x25519_pub) = 32),
    ed25519_pub BLOB NOT NULL CHECK (length(ed25519_pub) = 32)
) STRICT;

CREATE TABLE vaults (
    id                  BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16),
    sealed_meta         BLOB NOT NULL,
    current_key_version INT  NOT NULL CHECK (current_key_version BETWEEN 1 AND 4294967295),
    deleted             INT  NOT NULL DEFAULT 0 CHECK (deleted IN (0, 1))
) STRICT;

CREATE TABLE vault_key_wraps (
    vault_id         BLOB NOT NULL CHECK (length(vault_id) = 16) REFERENCES vaults (id),
    key_version      INT  NOT NULL CHECK (key_version BETWEEN 1 AND 4294967295),
    member_id        BLOB NOT NULL CHECK (length(member_id) = 16),
    recipient_x25519 BLOB NOT NULL CHECK (length(recipient_x25519) = 32),
    level            INT  NOT NULL CHECK (level IN (1, 2, 3)),
    commitment       BLOB NOT NULL CHECK (length(commitment) = 32),
    wrapped          BLOB NOT NULL,
    signer_id        BLOB NOT NULL CHECK (length(signer_id) = 16),
    signature        BLOB NOT NULL CHECK (length(signature) = 64),
    PRIMARY KEY (vault_id, key_version, member_id)
) STRICT;

-- Whoever writes to a vault chooses the ids in it, so one is only unique there.
CREATE TABLE items (
    vault_id        BLOB NOT NULL CHECK (length(vault_id) = 16) REFERENCES vaults (id),
    id              BLOB NOT NULL CHECK (length(id) = 16),
    revision        INT  NOT NULL CHECK (revision >= 1),
    key_version     INT  NOT NULL CHECK (key_version BETWEEN 1 AND 4294967295),
    sealed_item_key BLOB NOT NULL,
    sealed_content  BLOB NOT NULL,
    author_id       BLOB NOT NULL CHECK (length(author_id) = 16),
    deleted         INT  NOT NULL DEFAULT 0 CHECK (deleted IN (0, 1)),
    PRIMARY KEY (vault_id, id)
) STRICT;

-- entry holds LogEntry::to_bytes().
CREATE TABLE vault_log (
    vault_id BLOB NOT NULL CHECK (length(vault_id) = 16),
    seq      INT  NOT NULL CHECK (seq >= 0),
    entry    BLOB NOT NULL,
    PRIMARY KEY (vault_id, seq)
) STRICT;

-- The newest log head this device has seen, per vault.
CREATE TABLE vault_heads (
    vault_id BLOB NOT NULL PRIMARY KEY CHECK (length(vault_id) = 16),
    len      INT  NOT NULL CHECK (len >= 0),
    head     BLOB NOT NULL CHECK (length(head) = 32)
) STRICT;
