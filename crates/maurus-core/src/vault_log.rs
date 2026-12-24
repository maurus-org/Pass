//! The signed, hash-chained vault log (spec §7.3, §7.4, §7.4a).
//!
//! Every change to a vault appends a [`LogEntry`] signed by its author. Each
//! entry carries the hash of the one before, so a client that verifies the
//! whole chain with [`verify_chain`] and remembers the head it saw
//! ([`VerifiedLog::extends`]) detects entries that were withheld, reordered,
//! deleted, rolled back, injected without a valid signature, or written by an
//! author the caller does not allow.
//!
//! Signatures cover a hash of each item's *ciphertexts* ([`item_hash`]: the
//! sealed item key and the sealed content), and the log records exactly one
//! key commitment per vault key version. Together these stop a writer from
//! handing different members different keys for one version and a ciphertext
//! that decrypts differently under each. Every write uses the latest key
//! version, so a rotation cannot be undone by writing under a superseded key.
//!
//! # Wire format
//! An entry is stored as [`LogEntry::signing_bytes`] followed by the 64-byte
//! signature. The signing bytes are the `aad()` encoding (each field prefixed
//! by its length as a u32 big-endian) of the label `maurus/sig/vault-log/v1`
//! and the parts `vault_id (16) | seq (u64) | prev_hash (32) | tag (1) |
//! body fields | author (16)`. Body fields, by tag:
//!
//! | tag | body       | fields                                                                   |
//! |-----|------------|--------------------------------------------------------------------------|
//! | 1   | KeyVersion | `version (u32) \| commitment (32)`                                       |
//! | 2   | Meta       | `revision (u64) \| key_version (u32) \| meta_hash (32)`                  |
//! | 3   | ItemCreate | `item_id (16) \| revision (u64) \| key_version (u32) \| item_hash (32)` |
//! | 4   | ItemUpdate | `item_id (16) \| revision (u64) \| key_version (u32) \| item_hash (32)` |
//! | 5   | ItemDelete | `item_id (16) \| revision (u64)`                                         |
//!
//! Integers are big-endian and fixed-width.

use std::collections::BTreeMap;

use maurus_crypto::{AccountKeys, PublicIdentity, aad, verify};
use sha2::{Digest, Sha256};

use crate::{AccountId, CoreError, Id, ItemId, VaultId};

/// The signature label of a log entry. Changing it breaks every stored log.
const LABEL: &str = "maurus/sig/vault-log/v1";
/// Length of an encoded signature.
const SIGNATURE_LEN: usize = 64;
/// Domain label of [`item_hash`].
const ITEM_HASH_LABEL: &str = "maurus/item-hash/v1";

const TAG_KEY_VERSION: u8 = 1;
const TAG_META: u8 = 2;
const TAG_ITEM_CREATE: u8 = 3;
const TAG_ITEM_UPDATE: u8 = 4;
const TAG_ITEM_DELETE: u8 = 5;

const MALFORMED: CoreError = CoreError::Integrity("malformed vault log entry");

/// What a log entry records. Nothing here is secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryBody {
    /// A new vault key version and its public commitment (spec §7.3).
    /// Versions are recorded once each, in order 1, 2, 3…
    KeyVersion {
        /// The key version.
        version: u32,
        /// The key's one-way commitment.
        commitment: [u8; 32],
    },
    /// A new revision of the vault's metadata.
    Meta {
        /// The metadata revision: 1, 2, 3…
        revision: u64,
        /// The vault key version that seals the metadata; always the latest.
        key_version: u32,
        /// SHA-256 of the sealed metadata.
        meta_hash: [u8; 32],
    },
    /// An item's first revision.
    ItemCreate {
        /// The item.
        item_id: ItemId,
        /// Always 1.
        revision: u64,
        /// The vault key version that seals the item key; always the latest.
        key_version: u32,
        /// [`item_hash`] of the sealed item key and content.
        item_hash: [u8; 32],
    },
    /// A later revision of an item.
    ItemUpdate {
        /// The item.
        item_id: ItemId,
        /// The previous revision plus one.
        revision: u64,
        /// The vault key version that seals the item key; always the latest.
        key_version: u32,
        /// [`item_hash`] of the sealed item key and content.
        item_hash: [u8; 32],
    },
    /// An item's deletion. Nothing may follow it for that item.
    ItemDelete {
        /// The item.
        item_id: ItemId,
        /// The previous revision plus one.
        revision: u64,
    },
}

impl EntryBody {
    fn tag(&self) -> u8 {
        match self {
            Self::KeyVersion { .. } => TAG_KEY_VERSION,
            Self::Meta { .. } => TAG_META,
            Self::ItemCreate { .. } => TAG_ITEM_CREATE,
            Self::ItemUpdate { .. } => TAG_ITEM_UPDATE,
            Self::ItemDelete { .. } => TAG_ITEM_DELETE,
        }
    }

    /// The body fields in declaration order, fixed-width big-endian.
    fn fields(&self) -> Vec<Vec<u8>> {
        match self {
            Self::KeyVersion {
                version,
                commitment,
            } => vec![version.to_be_bytes().to_vec(), commitment.to_vec()],
            Self::Meta {
                revision,
                key_version,
                meta_hash,
            } => vec![
                revision.to_be_bytes().to_vec(),
                key_version.to_be_bytes().to_vec(),
                meta_hash.to_vec(),
            ],
            Self::ItemCreate {
                item_id,
                revision,
                key_version,
                item_hash,
            }
            | Self::ItemUpdate {
                item_id,
                revision,
                key_version,
                item_hash,
            } => vec![
                item_id.0.to_vec(),
                revision.to_be_bytes().to_vec(),
                key_version.to_be_bytes().to_vec(),
                item_hash.to_vec(),
            ],
            Self::ItemDelete { item_id, revision } => {
                vec![item_id.0.to_vec(), revision.to_be_bytes().to_vec()]
            }
        }
    }

    /// Reads the body fields of `tag`.
    fn read(tag: u8, reader: &mut Reader<'_>) -> Result<Self, CoreError> {
        Ok(match tag {
            TAG_KEY_VERSION => Self::KeyVersion {
                version: reader.u32()?,
                commitment: reader.array()?,
            },
            TAG_META => Self::Meta {
                revision: reader.u64()?,
                key_version: reader.u32()?,
                meta_hash: reader.array()?,
            },
            TAG_ITEM_CREATE => Self::ItemCreate {
                item_id: Id(reader.array()?),
                revision: reader.u64()?,
                key_version: reader.u32()?,
                item_hash: reader.array()?,
            },
            TAG_ITEM_UPDATE => Self::ItemUpdate {
                item_id: Id(reader.array()?),
                revision: reader.u64()?,
                key_version: reader.u32()?,
                item_hash: reader.array()?,
            },
            TAG_ITEM_DELETE => Self::ItemDelete {
                item_id: Id(reader.array()?),
                revision: reader.u64()?,
            },
            _ => return Err(MALFORMED),
        })
    }
}

/// One signed entry of a vault log. Nothing here is secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    /// The vault this entry belongs to.
    pub vault_id: VaultId,
    /// Position in the log, from 0.
    pub seq: u64,
    /// [`LogEntry::hash`] of the previous entry; zeros for the first.
    pub prev_hash: [u8; 32],
    /// What changed.
    pub body: EntryBody,
    /// The account that signed the entry.
    pub author: AccountId,
    /// The author's Ed25519 signature over [`LogEntry::signing_bytes`].
    pub signature: [u8; 64],
}

impl LogEntry {
    /// Builds and signs the entry that follows `prev`, or the first entry of a
    /// log if `prev` is `None`.
    ///
    /// # Panics
    /// If `prev` belongs to another vault, `prev.seq` is `u64::MAX`, or
    /// `keys` were zeroized.
    #[must_use]
    pub fn new_signed(
        prev: Option<&LogEntry>,
        vault_id: VaultId,
        body: EntryBody,
        author: AccountId,
        keys: &AccountKeys,
    ) -> LogEntry {
        let (seq, prev_hash) = match prev {
            None => (0, [0; 32]),
            Some(prev) => {
                assert_eq!(
                    prev.vault_id, vault_id,
                    "a vault log entry must follow an entry of the same vault"
                );
                (
                    prev.seq
                        .checked_add(1)
                        .expect("vault log sequence number overflow"),
                    prev.hash(),
                )
            }
        };
        let mut entry = LogEntry {
            vault_id,
            seq,
            prev_hash,
            body,
            author,
            signature: [0; 64],
        };
        entry.signature = keys.sign(LABEL, &refs(&entry.parts()));
        entry
    }

    /// The signed parts, in order, without the label.
    fn parts(&self) -> Vec<Vec<u8>> {
        let mut parts = vec![
            self.vault_id.0.to_vec(),
            self.seq.to_be_bytes().to_vec(),
            self.prev_hash.to_vec(),
            vec![self.body.tag()],
        ];
        parts.extend(self.body.fields());
        parts.push(self.author.0.to_vec());
        parts
    }

    /// The message the signature covers: the `aad()` encoding of the label
    /// and the parts.
    #[must_use]
    pub fn signing_bytes(&self) -> Vec<u8> {
        aad(LABEL, &refs(&self.parts())).as_bytes().to_vec()
    }

    /// SHA-256 of the signing bytes followed by the signature. The next entry
    /// links to this.
    #[must_use]
    pub fn hash(&self) -> [u8; 32] {
        Sha256::digest(self.to_bytes()).into()
    }

    /// The storage encoding: the signing bytes followed by the signature.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.signing_bytes();
        out.extend_from_slice(&self.signature);
        out
    }

    /// Decodes the output of [`LogEntry::to_bytes`]. Does not check the
    /// signature; [`verify_chain`] does.
    ///
    /// # Errors
    /// [`CoreError::Integrity`] for a wrong label, a wrong length prefix, an
    /// unknown tag, missing or trailing bytes, or any other encoding than the
    /// one [`LogEntry::to_bytes`] gives.
    pub fn from_bytes(bytes: &[u8]) -> Result<LogEntry, CoreError> {
        let mut reader = Reader { rest: bytes };
        if reader.field(LABEL.len())? != LABEL.as_bytes() {
            return Err(MALFORMED);
        }
        let vault_id = Id(reader.array()?);
        let seq = reader.u64()?;
        let prev_hash = reader.array()?;
        let [tag] = reader.array()?;
        let body = EntryBody::read(tag, &mut reader)?;
        let author = Id(reader.array()?);
        let signature = <[u8; SIGNATURE_LEN]>::try_from(reader.rest).map_err(|_| MALFORMED)?;
        let entry = LogEntry {
            vault_id,
            seq,
            prev_hash,
            body,
            author,
            signature,
        };
        // The parser is strict already; this makes "exactly one encoding" hold
        // by construction.
        if entry.to_bytes() == bytes {
            Ok(entry)
        } else {
            Err(MALFORMED)
        }
    }
}

/// Reads length-prefixed fields of a known size.
struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    /// The next field, which must be exactly `len` bytes long.
    fn field(&mut self, len: usize) -> Result<&'a [u8], CoreError> {
        let (prefix, rest) = self.rest.split_first_chunk::<4>().ok_or(MALFORMED)?;
        if usize::try_from(u32::from_be_bytes(*prefix)).ok() != Some(len) {
            return Err(MALFORMED);
        }
        let (value, rest) = rest.split_at_checked(len).ok_or(MALFORMED)?;
        self.rest = rest;
        Ok(value)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], CoreError> {
        self.field(N)?.try_into().map_err(|_| MALFORMED)
    }

    fn u32(&mut self) -> Result<u32, CoreError> {
        self.array().map(u32::from_be_bytes)
    }

    fn u64(&mut self) -> Result<u64, CoreError> {
        self.array().map(u64::from_be_bytes)
    }
}

fn refs(parts: &[Vec<u8>]) -> Vec<&[u8]> {
    parts.iter().map(Vec::as_slice).collect()
}

/// The hash an entry records for an item revision.
///
/// It covers the sealed item key and the sealed content (both ciphertexts,
/// never plaintext): `SHA-256(aad("maurus/item-hash/v1", [sealed_item_key,
/// sealed_content]))`. Whoever opens an item must recompute this from the
/// stored item key and content and compare it with the verified log's
/// [`ItemState::item_hash`] **before** decrypting either.
#[must_use]
pub fn item_hash(sealed_item_key: &[u8], sealed_content: &[u8]) -> [u8; 32] {
    Sha256::digest(aad(ITEM_HASH_LABEL, &[sealed_item_key, sealed_content]).as_bytes()).into()
}

/// The latest state of an item, as recorded by a verified log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemState {
    revision: u64,
    key_version: u32,
    item_hash: [u8; 32],
    deleted: bool,
}

impl ItemState {
    /// The latest revision, including a deletion.
    #[must_use]
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// The vault key version of the latest create or update.
    #[must_use]
    pub fn key_version(&self) -> u32 {
        self.key_version
    }

    /// [`item_hash`] of the latest revision; zeros once deleted.
    #[must_use]
    pub fn item_hash(&self) -> &[u8; 32] {
        &self.item_hash
    }

    /// Whether the item was deleted.
    #[must_use]
    pub fn is_deleted(&self) -> bool {
        self.deleted
    }
}

/// The latest metadata revision recorded by a log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetaState {
    revision: u64,
    key_version: u32,
    meta_hash: [u8; 32],
}

impl MetaState {
    /// The metadata revision.
    #[must_use]
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// The vault key version the metadata is sealed under.
    #[must_use]
    pub fn key_version(&self) -> u32 {
        self.key_version
    }

    /// The hash of the sealed metadata.
    #[must_use]
    pub fn meta_hash(&self) -> &[u8; 32] {
        &self.meta_hash
    }
}

/// What a prefix of a verified log records. Read-only outside this module.
///
/// The authorization hook of [`verify_chain`] sees the state *before* the
/// entry it judges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogState {
    len: u64,
    key_commitments: BTreeMap<u32, [u8; 32]>,
    meta: Option<MetaState>,
    items: BTreeMap<ItemId, ItemState>,
}

impl LogState {
    /// The state before the first entry.
    fn empty() -> Self {
        Self {
            len: 0,
            key_commitments: BTreeMap::new(),
            meta: None,
            items: BTreeMap::new(),
        }
    }

    /// Number of entries applied, which is also the `seq` of the next one.
    #[must_use]
    pub fn len(&self) -> u64 {
        self.len
    }

    /// Whether no entry was applied yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The newest vault key version, or 0 before the first.
    #[must_use]
    pub fn latest_key_version(&self) -> u32 {
        self.key_commitments
            .keys()
            .next_back()
            .copied()
            .unwrap_or(0)
    }

    /// The commitment of each vault key version.
    #[must_use]
    pub fn key_commitments(&self) -> &BTreeMap<u32, [u8; 32]> {
        &self.key_commitments
    }

    /// The latest metadata revision, if any.
    #[must_use]
    pub fn meta(&self) -> Option<&MetaState> {
        self.meta.as_ref()
    }

    /// Every item the log mentions, deleted ones included.
    #[must_use]
    pub fn items(&self) -> &BTreeMap<ItemId, ItemState> {
        &self.items
    }

    /// One item's state.
    #[must_use]
    pub fn item(&self, item_id: &ItemId) -> Option<&ItemState> {
        self.items.get(item_id)
    }
}

/// The result of [`verify_chain`]: what a fully verified log records.
///
/// Only [`verify_chain`] can build one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedLog {
    state: LogState,
    head_hash: [u8; 32],
    /// The hash of every entry, in order.
    hashes: Vec<[u8; 32]>,
}

impl VerifiedLog {
    /// Hash of the last entry.
    #[must_use]
    pub fn head_hash(&self) -> &[u8; 32] {
        &self.head_hash
    }

    /// Number of entries; never 0.
    #[must_use]
    pub fn len(&self) -> u64 {
        self.state.len
    }

    /// Always `false`: an empty log does not verify.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.state.is_empty()
    }

    /// The full state the log records.
    #[must_use]
    pub fn state(&self) -> &LogState {
        &self.state
    }

    /// The newest vault key version.
    #[must_use]
    pub fn latest_key_version(&self) -> u32 {
        self.state.latest_key_version()
    }

    /// The commitment of each vault key version.
    #[must_use]
    pub fn key_commitments(&self) -> &BTreeMap<u32, [u8; 32]> {
        self.state.key_commitments()
    }

    /// The latest metadata revision, if any.
    #[must_use]
    pub fn meta(&self) -> Option<&MetaState> {
        self.state.meta()
    }

    /// Every item the log mentions, deleted ones included.
    #[must_use]
    pub fn items(&self) -> &BTreeMap<ItemId, ItemState> {
        self.state.items()
    }

    /// One item's state.
    #[must_use]
    pub fn item(&self, item_id: &ItemId) -> Option<&ItemState> {
        self.state.item(item_id)
    }

    /// Whether this log continues a log of `known_len` entries whose last
    /// entry hashed to `known_head`, such as the head a client stored after
    /// its previous verification.
    ///
    /// `false` means the log was truncated, rolled back or forked since then.
    /// A `known_len` of 0 (nothing seen yet) is extended by every log.
    #[must_use]
    pub fn extends(&self, known_len: u64, known_head: &[u8; 32]) -> bool {
        if known_len == 0 {
            return true;
        }
        known_len <= self.len()
            && usize::try_from(known_len - 1)
                .ok()
                .and_then(|index| self.hashes.get(index))
                == Some(known_head)
    }
}

/// Verifies a whole vault log and returns what it records.
///
/// `lookup` gives the public identity of an author. `may_author` decides
/// whether an entry's author may make that change, given the state of the log
/// before the entry; it only sees entries whose signature verified. Phase 1
/// allows only the local account; later phases check the author's level in
/// the organization log at that point.
///
/// # Errors
/// [`CoreError::Integrity`], with a short non-secret reason, if:
/// - the log is empty;
/// - the sequence numbers do not run 0, 1, 2…;
/// - an entry does not link to the hash of the one before (the first to
///   zeros);
/// - an entry belongs to another vault;
/// - an author is unknown, did not sign the entry, or may not make it;
/// - the first entry is not key version 1, or key versions are not 1, 2, 3…
///   in order (so each version has exactly one commitment);
/// - metadata revisions are not 1, 2, 3…, or metadata is not sealed under the
///   latest key version;
/// - an item's entries are not one create with revision 1, then updates and
///   at most one delete, each the previous revision plus one, with every
///   create and update under the latest key version.
pub fn verify_chain(
    entries: &[LogEntry],
    vault_id: VaultId,
    lookup: impl Fn(&AccountId) -> Option<PublicIdentity>,
    may_author: impl Fn(&LogEntry, &LogState) -> bool,
) -> Result<VerifiedLog, CoreError> {
    #[cfg(test)]
    VERIFIED.with(|verified| {
        let (logs, all) = verified.get();
        verified.set((logs + 1, all + entries.len()));
    });
    if entries.is_empty() {
        return Err(CoreError::Integrity("empty vault log"));
    }
    let mut state = LogState::empty();
    let mut hashes: Vec<[u8; 32]> = Vec::with_capacity(entries.len());

    for entry in entries {
        if entry.seq != state.len {
            return Err(CoreError::Integrity("vault log sequence is not contiguous"));
        }
        if entry.vault_id != vault_id {
            return Err(CoreError::Integrity(
                "vault log entry belongs to another vault",
            ));
        }
        if entry.prev_hash != hashes.last().copied().unwrap_or([0; 32]) {
            return Err(CoreError::Integrity("vault log hash link is broken"));
        }
        let author =
            lookup(&entry.author).ok_or(CoreError::Integrity("vault log author is unknown"))?;
        verify(&author, LABEL, &refs(&entry.parts()), &entry.signature)
            .map_err(|_| CoreError::Integrity("vault log signature is invalid"))?;
        if !may_author(entry, &state) {
            return Err(CoreError::Integrity("vault log author is not authorized"));
        }
        if state.is_empty() && !matches!(entry.body, EntryBody::KeyVersion { version: 1, .. }) {
            return Err(CoreError::Integrity(
                "vault log must start with key version 1",
            ));
        }
        apply(&entry.body, &mut state)?;
        state.len = state
            .len
            .checked_add(1)
            .ok_or(CoreError::Integrity("vault log is too long"))?;
        hashes.push(entry.hash());
    }

    Ok(VerifiedLog {
        head_hash: *hashes.last().expect("the log is not empty"),
        state,
        hashes,
    })
}

#[cfg(test)]
thread_local! {
    /// How many logs [`verify_chain`] was given on this thread, and how many
    /// entries in all.
    pub(crate) static VERIFIED: std::cell::Cell<(usize, usize)> =
        const { std::cell::Cell::new((0, 0)) };
}

/// Checks one entry body against the state so far and applies it.
fn apply(body: &EntryBody, state: &mut LogState) -> Result<(), CoreError> {
    const OUT_OF_ORDER: CoreError = CoreError::Integrity("vault log item revision is out of order");
    const NOT_LATEST_KEY: CoreError =
        CoreError::Integrity("vault log write does not use the latest key version");
    const NOT_CREATED: CoreError =
        CoreError::Integrity("vault log item was changed before it was created");
    const DELETED: CoreError = CoreError::Integrity("vault log item was changed after deletion");

    let latest_key_version = state.latest_key_version();
    // Checks that a live item exists and that `revision` follows it.
    let check_live = |items: &BTreeMap<ItemId, ItemState>, item_id: &ItemId, revision: u64| {
        let item = items.get(item_id).ok_or(NOT_CREATED)?;
        if item.deleted {
            return Err(DELETED);
        }
        if item.revision.checked_add(1) != Some(revision) {
            return Err(OUT_OF_ORDER);
        }
        Ok(())
    };

    match *body {
        EntryBody::KeyVersion {
            version,
            commitment,
        } => {
            // Exactly 1, 2, 3…: this also rejects a second commitment for a
            // version already recorded.
            if latest_key_version.checked_add(1) != Some(version) {
                return Err(CoreError::Integrity(
                    "vault log key versions are out of order",
                ));
            }
            state.key_commitments.insert(version, commitment);
        }
        EntryBody::Meta {
            revision,
            key_version,
            meta_hash,
        } => {
            let previous = state.meta.map_or(0, |meta| meta.revision);
            if previous.checked_add(1) != Some(revision) {
                return Err(CoreError::Integrity(
                    "vault log meta revision is out of order",
                ));
            }
            if key_version != latest_key_version {
                return Err(NOT_LATEST_KEY);
            }
            state.meta = Some(MetaState {
                revision,
                key_version,
                meta_hash,
            });
        }
        EntryBody::ItemCreate {
            item_id,
            revision,
            key_version,
            item_hash,
        } => {
            if state.items.contains_key(&item_id) {
                return Err(CoreError::Integrity("vault log item was created twice"));
            }
            if revision != 1 {
                return Err(OUT_OF_ORDER);
            }
            if key_version != latest_key_version {
                return Err(NOT_LATEST_KEY);
            }
            state.items.insert(
                item_id,
                ItemState {
                    revision,
                    key_version,
                    item_hash,
                    deleted: false,
                },
            );
        }
        EntryBody::ItemUpdate {
            item_id,
            revision,
            key_version,
            item_hash,
        } => {
            check_live(&state.items, &item_id, revision)?;
            if key_version != latest_key_version {
                return Err(NOT_LATEST_KEY);
            }
            state.items.insert(
                item_id,
                ItemState {
                    revision,
                    key_version,
                    item_hash,
                    deleted: false,
                },
            );
        }
        EntryBody::ItemDelete { item_id, revision } => {
            check_live(&state.items, &item_id, revision)?;
            let item = state
                .items
                .get_mut(&item_id)
                .expect("checked by check_live");
            item.revision = revision;
            item.item_hash = [0; 32];
            item.deleted = true;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use maurus_crypto::{AccountKeys, PublicIdentity};

    use super::*;

    struct Fixture {
        vault: VaultId,
        me: AccountId,
        keys: AccountKeys,
    }

    impl Fixture {
        fn new() -> Self {
            Self {
                vault: Id::random(),
                me: Id::random(),
                keys: AccountKeys::generate(),
            }
        }

        fn lookup(&self) -> impl Fn(&AccountId) -> Option<PublicIdentity> + '_ {
            move |id| (*id == self.me).then(|| self.keys.public())
        }

        fn append(&self, chain: &mut Vec<LogEntry>, body: EntryBody) {
            let entry = LogEntry::new_signed(chain.last(), self.vault, body, self.me, &self.keys);
            chain.push(entry);
        }

        fn verify(&self, chain: &[LogEntry]) -> Result<VerifiedLog, CoreError> {
            verify_chain(chain, self.vault, self.lookup(), |entry, _| {
                entry.author == self.me
            })
        }

        /// Signs `entry` again after a test changed its fields.
        fn resign(&self, entry: &mut LogEntry) {
            entry.signature = self.keys.sign(LABEL, &refs(&entry.parts()));
        }

        fn genesis(&self) -> Vec<LogEntry> {
            let mut chain = Vec::new();
            self.append(&mut chain, key_version(1));
            chain
        }

        /// Key version 1, then create, update and delete of one item.
        fn chain_of_three_items(&self, item: ItemId) -> Vec<LogEntry> {
            let mut chain = self.genesis();
            self.append(&mut chain, create(item, 1));
            self.append(&mut chain, update(item, 2));
            self.append(&mut chain, delete(item, 3));
            chain
        }
    }

    fn key_version(version: u32) -> EntryBody {
        EntryBody::KeyVersion {
            version,
            commitment: [u8::try_from(version).unwrap(); 32],
        }
    }

    fn meta(revision: u64, key_version: u32) -> EntryBody {
        EntryBody::Meta {
            revision,
            key_version,
            meta_hash: [u8::try_from(revision).unwrap(); 32],
        }
    }

    fn hash_of(revision: u64) -> [u8; 32] {
        item_hash(b"sealed item key", &revision.to_be_bytes())
    }

    fn create_under(item_id: ItemId, revision: u64, key_version: u32) -> EntryBody {
        EntryBody::ItemCreate {
            item_id,
            revision,
            key_version,
            item_hash: hash_of(revision),
        }
    }

    fn update_under(item_id: ItemId, revision: u64, key_version: u32) -> EntryBody {
        EntryBody::ItemUpdate {
            item_id,
            revision,
            key_version,
            item_hash: hash_of(revision),
        }
    }

    fn create(item_id: ItemId, revision: u64) -> EntryBody {
        create_under(item_id, revision, 1)
    }

    fn update(item_id: ItemId, revision: u64) -> EntryBody {
        update_under(item_id, revision, 1)
    }

    fn delete(item_id: ItemId, revision: u64) -> EntryBody {
        EntryBody::ItemDelete { item_id, revision }
    }

    fn assert_integrity(result: Result<VerifiedLog, CoreError>, reason: &str) {
        match result {
            Err(CoreError::Integrity(got)) => assert_eq!(got, reason),
            other => panic!("expected Integrity({reason:?}), got {other:?}"),
        }
    }

    const NOT_LATEST_KEY: &str = "vault log write does not use the latest key version";
    const OUT_OF_ORDER: &str = "vault log item revision is out of order";

    #[test]
    fn chain_of_three_verifies() {
        let f = Fixture::new();
        let chain = f.chain_of_three_items(Id::random());
        let log = f.verify(&chain).unwrap();
        assert_eq!(log.len(), 4);
        assert!(!log.is_empty());
        assert_eq!(log.head_hash(), &chain[3].hash());
        assert_eq!(chain[0].seq, 0);
        assert_eq!(chain[0].prev_hash, [0; 32]);
        for pair in chain.windows(2) {
            assert_eq!(pair[1].seq, pair[0].seq + 1);
            assert_eq!(pair[1].prev_hash, pair[0].hash());
        }
    }

    #[test]
    fn rejects_empty_chain() {
        let f = Fixture::new();
        assert_integrity(f.verify(&[]), "empty vault log");
    }

    #[test]
    fn rejects_gap_in_seq() {
        let f = Fixture::new();
        let mut chain = f.chain_of_three_items(Id::random());
        chain.remove(2);
        assert_integrity(f.verify(&chain), "vault log sequence is not contiguous");

        // Renumbering and re-signing still breaks the hash link.
        chain[2].seq = 2;
        f.resign(&mut chain[2]);
        assert_integrity(f.verify(&chain), "vault log hash link is broken");
    }

    #[test]
    fn rejects_reordered_entries() {
        let f = Fixture::new();
        let mut chain = f.chain_of_three_items(Id::random());
        chain.swap(1, 2);
        assert_integrity(f.verify(&chain), "vault log sequence is not contiguous");
    }

    #[test]
    fn rejects_tampered_prev_hash() {
        let f = Fixture::new();
        let mut chain = f.chain_of_three_items(Id::random());
        chain[2].prev_hash[0] ^= 1;
        assert_integrity(f.verify(&chain), "vault log hash link is broken");
        // Even when the author re-signs it.
        f.resign(&mut chain[2]);
        assert_integrity(f.verify(&chain), "vault log hash link is broken");

        let mut chain = f.chain_of_three_items(Id::random());
        chain[0].prev_hash = [1; 32];
        f.resign(&mut chain[0]);
        assert_integrity(f.verify(&chain), "vault log hash link is broken");
    }

    #[test]
    fn rejects_bad_signature() {
        let f = Fixture::new();
        let mut chain = f.chain_of_three_items(Id::random());
        chain[3].signature[10] ^= 1;
        assert_integrity(f.verify(&chain), "vault log signature is invalid");

        // A changed field without a new signature.
        let mut chain = f.chain_of_three_items(Id::random());
        if let EntryBody::ItemDelete { revision, .. } = &mut chain[3].body {
            *revision = 7;
        }
        assert_integrity(f.verify(&chain), "vault log signature is invalid");

        // Signed by somebody else's key under the author's id.
        let mut chain = f.chain_of_three_items(Id::random());
        chain[3].signature = AccountKeys::generate().sign(LABEL, &refs(&chain[3].parts()));
        assert_integrity(f.verify(&chain), "vault log signature is invalid");
    }

    #[test]
    fn rejects_label_swap() {
        let f = Fixture::new();
        let mut chain = f.chain_of_three_items(Id::random());
        chain[1].signature = f
            .keys
            .sign("maurus/sig/vault-key-grant/v1", &refs(&chain[1].parts()));
        assert_integrity(f.verify(&chain), "vault log signature is invalid");
    }

    #[test]
    fn rejects_unknown_author() {
        let f = Fixture::new();
        let mut chain = f.genesis();
        let stranger = Id::random();
        chain.push(LogEntry::new_signed(
            chain.last(),
            f.vault,
            create(Id::random(), 1),
            stranger,
            &f.keys,
        ));
        assert_integrity(f.verify(&chain), "vault log author is unknown");
    }

    #[test]
    fn rejects_unauthorized_author() {
        let f = Fixture::new();
        let chain = f.chain_of_three_items(Id::random());
        let result = verify_chain(&chain, f.vault, f.lookup(), |entry, _| {
            !matches!(entry.body, EntryBody::ItemDelete { .. })
        });
        assert_integrity(result, "vault log author is not authorized");
    }

    #[test]
    fn authorization_hook_sees_position_and_state() {
        // Only `admin` may add key versions after the first entry; everything
        // else must come from `me`.
        let f = Fixture::new();
        let admin = Id::random();
        let admin_keys = AccountKeys::generate();
        let lookup = |id: &AccountId| {
            if *id == f.me {
                Some(f.keys.public())
            } else if *id == admin {
                Some(admin_keys.public())
            } else {
                None
            }
        };
        let seen = std::cell::RefCell::new(Vec::new());
        let hook = |entry: &LogEntry, state: &LogState| {
            seen.borrow_mut()
                .push((entry.seq, state.len(), state.latest_key_version()));
            match entry.body {
                EntryBody::KeyVersion { .. } if !state.is_empty() => entry.author == admin,
                _ => entry.author == f.me,
            }
        };

        let item = Id::random();
        let mut chain = f.genesis();
        f.append(&mut chain, create(item, 1));
        let mut by_admin = chain.clone();
        by_admin.push(LogEntry::new_signed(
            by_admin.last(),
            f.vault,
            key_version(2),
            admin,
            &admin_keys,
        ));
        f.append(&mut by_admin, update_under(item, 2, 2));
        let log = verify_chain(&by_admin, f.vault, lookup, hook).unwrap();
        assert_eq!(log.latest_key_version(), 2);
        // The hook saw each entry with the state before it.
        assert_eq!(*seen.borrow(), [(0, 0, 0), (1, 1, 1), (2, 2, 1), (3, 3, 2)]);

        // The same rotation by `me` is refused.
        f.append(&mut chain, key_version(2));
        assert_integrity(
            verify_chain(&chain, f.vault, lookup, hook),
            "vault log author is not authorized",
        );
    }

    #[test]
    fn rejects_entry_from_other_vault() {
        let f = Fixture::new();
        let chain = f.chain_of_three_items(Id::random());
        let result = verify_chain(&chain, Id::random(), f.lookup(), |_, _| true);
        assert_integrity(result, "vault log entry belongs to another vault");

        // One foreign entry, correctly linked and signed.
        let mut chain = f.genesis();
        f.append(&mut chain, create(Id::random(), 1));
        chain[1].vault_id = Id::random();
        f.resign(&mut chain[1]);
        assert_integrity(f.verify(&chain), "vault log entry belongs to another vault");
    }

    #[test]
    #[should_panic(expected = "a vault log entry must follow an entry of the same vault")]
    fn new_signed_panics_on_vault_mismatch() {
        let f = Fixture::new();
        let genesis = f.genesis();
        let _ = LogEntry::new_signed(
            genesis.last(),
            Id::random(),
            create(Id::random(), 1),
            f.me,
            &f.keys,
        );
    }

    #[test]
    fn rejects_first_entry_not_keyversion_1() {
        let f = Fixture::new();
        let mut chain = Vec::new();
        f.append(&mut chain, create(Id::random(), 1));
        assert_integrity(f.verify(&chain), "vault log must start with key version 1");

        let mut chain = Vec::new();
        f.append(&mut chain, key_version(2));
        assert_integrity(f.verify(&chain), "vault log must start with key version 1");
    }

    #[test]
    fn rejects_duplicate_key_version() {
        let f = Fixture::new();
        let mut chain = f.genesis();
        f.append(&mut chain, key_version(2));
        f.append(&mut chain, key_version(2));
        assert_integrity(f.verify(&chain), "vault log key versions are out of order");

        // Version 1 again, with a different commitment.
        let mut chain = f.genesis();
        f.append(
            &mut chain,
            EntryBody::KeyVersion {
                version: 1,
                commitment: [9; 32],
            },
        );
        assert_integrity(f.verify(&chain), "vault log key versions are out of order");
    }

    #[test]
    fn rejects_key_version_gap() {
        let f = Fixture::new();
        let mut chain = f.genesis();
        f.append(&mut chain, key_version(3));
        assert_integrity(f.verify(&chain), "vault log key versions are out of order");
    }

    #[test]
    fn rejects_item_with_unrecorded_key_version() {
        let f = Fixture::new();
        let item = Id::random();
        let mut chain = f.genesis();
        f.append(&mut chain, create_under(item, 1, 2));
        assert_integrity(f.verify(&chain), NOT_LATEST_KEY);

        let mut chain = f.genesis();
        f.append(&mut chain, create(item, 1));
        f.append(&mut chain, update_under(item, 2, 0));
        assert_integrity(f.verify(&chain), NOT_LATEST_KEY);

        // Recorded later is not good enough.
        let mut chain = f.genesis();
        f.append(&mut chain, create_under(item, 1, 2));
        f.append(&mut chain, key_version(2));
        assert_integrity(f.verify(&chain), NOT_LATEST_KEY);
    }

    #[test]
    fn rejects_item_write_with_superseded_key_version() {
        let f = Fixture::new();
        let item = Id::random();
        let mut rotated = f.genesis();
        f.append(&mut rotated, create(item, 1));
        f.append(&mut rotated, key_version(2));

        let mut chain = rotated.clone();
        f.append(&mut chain, create_under(Id::random(), 1, 1));
        assert_integrity(f.verify(&chain), NOT_LATEST_KEY);

        let mut chain = rotated.clone();
        f.append(&mut chain, update_under(item, 2, 1));
        assert_integrity(f.verify(&chain), NOT_LATEST_KEY);

        let mut chain = rotated;
        f.append(&mut chain, update_under(item, 2, 2));
        assert!(f.verify(&chain).is_ok());
    }

    #[test]
    fn rejects_meta_with_superseded_key_version() {
        let f = Fixture::new();
        let mut chain = f.genesis();
        f.append(&mut chain, meta(1, 1));
        f.append(&mut chain, key_version(2));
        f.append(&mut chain, meta(2, 1));
        assert_integrity(f.verify(&chain), NOT_LATEST_KEY);
        chain.pop();
        f.append(&mut chain, meta(2, 3));
        assert_integrity(f.verify(&chain), NOT_LATEST_KEY);
        chain.pop();
        f.append(&mut chain, meta(2, 2));
        assert!(f.verify(&chain).is_ok());
    }

    #[test]
    fn item_written_under_old_key_verifies_after_rotation() {
        let f = Fixture::new();
        let (old, deleted) = (Id::random(), Id::random());
        let mut chain = f.genesis();
        f.append(&mut chain, create(old, 1));
        f.append(&mut chain, update(old, 2));
        f.append(&mut chain, create(deleted, 1));
        f.append(&mut chain, key_version(2));
        // Deleting needs no key, so an item last written under v1 can be.
        f.append(&mut chain, delete(deleted, 2));
        let log = f.verify(&chain).unwrap();
        assert_eq!(log.latest_key_version(), 2);
        let item = log.item(&old).unwrap();
        assert_eq!(item.key_version(), 1);
        assert_eq!(item.revision(), 2);
        assert_eq!(item.item_hash(), &hash_of(2));
        assert!(!item.is_deleted());
        assert!(log.item(&deleted).unwrap().is_deleted());
    }

    #[test]
    fn rejects_meta_revision_out_of_order() {
        const REASON: &str = "vault log meta revision is out of order";
        let f = Fixture::new();
        for first in [0, 2] {
            let mut chain = f.genesis();
            f.append(&mut chain, meta(first, 1));
            assert_integrity(f.verify(&chain), REASON);
        }

        let mut chain = f.genesis();
        f.append(&mut chain, meta(1, 1));
        f.append(&mut chain, meta(2, 1));
        assert!(f.verify(&chain).is_ok());
        for next in [1, 2, 4] {
            let mut bad = chain.clone();
            f.append(&mut bad, meta(next, 1));
            assert_integrity(f.verify(&bad), REASON);
        }
    }

    #[test]
    fn rejects_revision_rollback() {
        let f = Fixture::new();
        let item = Id::random();
        let mut chain = f.genesis();
        f.append(&mut chain, create(item, 1));
        f.append(&mut chain, update(item, 2));
        f.append(&mut chain, update(item, 2));
        assert_integrity(f.verify(&chain), OUT_OF_ORDER);

        let mut chain = f.genesis();
        f.append(&mut chain, create(item, 1));
        f.append(&mut chain, update(item, 3));
        assert_integrity(f.verify(&chain), OUT_OF_ORDER);

        let mut chain = f.genesis();
        f.append(&mut chain, create(item, 2));
        assert_integrity(f.verify(&chain), OUT_OF_ORDER);

        let mut chain = f.genesis();
        f.append(&mut chain, create(item, 1));
        f.append(&mut chain, update(item, u64::MAX));
        assert_integrity(f.verify(&chain), OUT_OF_ORDER);
    }

    #[test]
    fn rejects_delete_revision_out_of_order() {
        let f = Fixture::new();
        let item = Id::random();
        let mut chain = f.genesis();
        f.append(&mut chain, create(item, 1));
        f.append(&mut chain, update(item, 2));
        for revision in [1, 2, 4] {
            let mut bad = chain.clone();
            f.append(&mut bad, delete(item, revision));
            assert_integrity(f.verify(&bad), OUT_OF_ORDER);
        }
        f.append(&mut chain, delete(item, 3));
        assert!(f.verify(&chain).is_ok());
    }

    #[test]
    fn rejects_double_create() {
        let f = Fixture::new();
        let item = Id::random();
        let mut chain = f.genesis();
        f.append(&mut chain, create(item, 1));
        f.append(&mut chain, create(item, 2));
        assert_integrity(f.verify(&chain), "vault log item was created twice");

        // Not even after a delete.
        let mut chain = f.genesis();
        f.append(&mut chain, create(item, 1));
        f.append(&mut chain, delete(item, 2));
        f.append(&mut chain, create(item, 1));
        assert_integrity(f.verify(&chain), "vault log item was created twice");
    }

    #[test]
    fn rejects_update_before_create() {
        const REASON: &str = "vault log item was changed before it was created";
        let f = Fixture::new();
        let mut chain = f.genesis();
        f.append(&mut chain, update(Id::random(), 1));
        assert_integrity(f.verify(&chain), REASON);

        let mut chain = f.genesis();
        f.append(&mut chain, delete(Id::random(), 1));
        assert_integrity(f.verify(&chain), REASON);
    }

    #[test]
    fn rejects_update_after_delete() {
        let f = Fixture::new();
        let item = Id::random();
        let mut chain = f.chain_of_three_items(item);
        f.append(&mut chain, update(item, 4));
        assert_integrity(
            f.verify(&chain),
            "vault log item was changed after deletion",
        );

        let mut chain = f.chain_of_three_items(item);
        f.append(&mut chain, delete(item, 4));
        assert_integrity(
            f.verify(&chain),
            "vault log item was changed after deletion",
        );
    }

    #[test]
    fn rejects_truncation_against_known_head() {
        let f = Fixture::new();
        let chain = f.chain_of_three_items(Id::random());
        let stored = f.verify(&chain).unwrap();

        // The server drops the last entry: the shorter chain is still valid on
        // its own, but its head differs and it does not extend the stored one.
        let truncated = f.verify(&chain[..3]).unwrap();
        assert_ne!(truncated.head_hash(), stored.head_hash());
        assert!(!truncated.extends(stored.len(), stored.head_hash()));
        assert!(stored.extends(stored.len(), stored.head_hash()));
    }

    #[test]
    fn extends_detects_truncation_and_fork() {
        let f = Fixture::new();
        let item = Id::random();
        let mut chain = f.genesis();
        f.append(&mut chain, create(item, 1));
        let known = f.verify(&chain).unwrap();

        // A longer chain with the same prefix extends the known head.
        let mut longer = chain.clone();
        f.append(&mut longer, update(item, 2));
        f.append(&mut longer, update(item, 3));
        let longer_log = f.verify(&longer).unwrap();
        assert!(longer_log.extends(known.len(), known.head_hash()));
        assert!(longer_log.extends(0, &[0xff; 32]));
        assert!(longer_log.extends(1, &chain[0].hash()));

        // Truncated below the known length.
        let short = f.verify(&chain[..1]).unwrap();
        assert!(!short.extends(known.len(), known.head_hash()));

        // A fork: the same first entry, then a different entry at the known
        // position.
        let mut fork = f.genesis();
        f.append(&mut fork, create(Id::random(), 1));
        f.append(&mut fork, create(item, 1));
        assert_eq!(fork[0], chain[0]);
        let fork_log = f.verify(&fork).unwrap();
        assert!(!fork_log.extends(known.len(), known.head_hash()));
        // A wrong head at the right length.
        assert!(!longer_log.extends(known.len(), &[0; 32]));
    }

    #[test]
    fn verified_log_reports_state() {
        let f = Fixture::new();
        let (kept, deleted) = (Id::random(), Id::random());
        let mut chain = f.genesis();
        f.append(&mut chain, meta(1, 1));
        f.append(&mut chain, create(kept, 1));
        f.append(&mut chain, key_version(2));
        f.append(
            &mut chain,
            EntryBody::ItemUpdate {
                item_id: kept,
                revision: 2,
                key_version: 2,
                item_hash: [7; 32],
            },
        );
        f.append(&mut chain, create_under(deleted, 1, 2));
        f.append(&mut chain, delete(deleted, 2));
        f.append(&mut chain, meta(2, 2));

        let log = f.verify(&chain).unwrap();
        assert_eq!(log.len(), 8);
        assert_eq!(log.state().len(), 8);
        assert_eq!(log.head_hash(), &chain[7].hash());
        assert_eq!(
            log.key_commitments(),
            &BTreeMap::from([(1, [1; 32]), (2, [2; 32])])
        );
        assert_eq!(log.latest_key_version(), 2);
        let meta = log.meta().unwrap();
        assert_eq!(
            (meta.revision(), meta.key_version(), meta.meta_hash()),
            (2, 2, &[2; 32])
        );
        assert_eq!(log.items().len(), 2);
        assert_eq!(
            log.item(&kept),
            Some(&ItemState {
                revision: 2,
                key_version: 2,
                item_hash: [7; 32],
                deleted: false
            })
        );
        assert_eq!(
            log.item(&deleted),
            Some(&ItemState {
                revision: 2,
                key_version: 2,
                item_hash: [0; 32],
                deleted: true
            })
        );
        assert_eq!(log.item(&Id::random()), None);

        let bare = f.verify(&f.genesis()).unwrap();
        assert_eq!(bare.meta(), None);
        assert!(bare.items().is_empty());
    }

    fn hex(text: &str) -> Vec<u8> {
        let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
        digits
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    #[test]
    fn item_hash_golden() {
        // aad("maurus/item-hash/v1", ["k", "c"]), written out by hand.
        let encoded = hex(concat!(
            "00000013 6d61757275732f6974656d2d686173682f7631",
            "00000001 6b",
            "00000001 63",
        ));
        let expected: [u8; 32] = Sha256::digest(&encoded).into();
        assert_eq!(item_hash(b"k", b"c"), expected);
        assert_eq!(
            expected.to_vec(),
            hex("14b56e76a63b38fab9e2c746196bc69b25b6ceca7e679815a37b73291ae54aa6")
        );
        // The boundary between key and content is bound.
        assert_ne!(item_hash(b"kc", b""), item_hash(b"k", b"c"));
        assert_ne!(item_hash(b"c", b"k"), item_hash(b"k", b"c"));
    }

    /// `N` bytes counting up from `start`.
    fn counting<const N: usize>(start: u8) -> [u8; N] {
        std::array::from_fn(|i| start + u8::try_from(i).unwrap())
    }

    /// The golden entry of each variant, and its signing bytes written out by
    /// hand from the layout in the module documentation.
    fn golden() -> Vec<(LogEntry, Vec<u8>)> {
        const HEAD: &str = concat!(
            "00000017 6d61757275732f7369672f7661756c742d6c6f672f7631", // label
            "00000010 101112131415161718191a1b1c1d1e1f",               // vault_id
            "00000008 0102030405060708",                               // seq
            "00000020 202122232425262728292a2b2c2d2e2f",               // prev_hash
            "         303132333435363738393a3b3c3d3e3f",
        );
        const AUTHOR: &str = "00000010 404142434445464748494a4b4c4d4e4f";
        const ITEM: &str = concat!(
            "00000010 909192939495969798999a9b9c9d9e9f", // item_id
            "00000008 3132333435363738",                 // revision
        );
        const KEYED_ITEM: &str = concat!(
            "00000004 41424344",                         // key_version
            "00000020 a0a1a2a3a4a5a6a7a8a9aaabacadaeaf", // item_hash
            "         b0b1b2b3b4b5b6b7b8b9babbbcbdbebf",
        );
        let item_id = Id(counting(0x90));
        let bodies = [
            (
                EntryBody::KeyVersion {
                    version: 0x0a0b_0c0d,
                    commitment: counting(0x50),
                },
                concat!(
                    "00000001 01",
                    "00000004 0a0b0c0d",
                    "00000020 505152535455565758595a5b5c5d5e5f",
                    "         606162636465666768696a6b6c6d6e6f",
                )
                .to_owned(),
            ),
            (
                EntryBody::Meta {
                    revision: 0x1112_1314_1516_1718,
                    key_version: 0x2122_2324,
                    meta_hash: counting(0x70),
                },
                concat!(
                    "00000001 02",
                    "00000008 1112131415161718",
                    "00000004 21222324",
                    "00000020 707172737475767778797a7b7c7d7e7f",
                    "         808182838485868788898a8b8c8d8e8f",
                )
                .to_owned(),
            ),
            (
                EntryBody::ItemCreate {
                    item_id,
                    revision: 0x3132_3334_3536_3738,
                    key_version: 0x4142_4344,
                    item_hash: counting(0xa0),
                },
                format!("00000001 03 {ITEM} {KEYED_ITEM}"),
            ),
            (
                EntryBody::ItemUpdate {
                    item_id,
                    revision: 0x3132_3334_3536_3738,
                    key_version: 0x4142_4344,
                    item_hash: counting(0xa0),
                },
                format!("00000001 04 {ITEM} {KEYED_ITEM}"),
            ),
            (
                EntryBody::ItemDelete {
                    item_id,
                    revision: 0x3132_3334_3536_3738,
                },
                format!("00000001 05 {ITEM}"),
            ),
        ];
        bodies
            .into_iter()
            .map(|(body, body_hex)| {
                let entry = LogEntry {
                    vault_id: Id(counting(0x10)),
                    seq: 0x0102_0304_0506_0708,
                    prev_hash: counting(0x20),
                    body,
                    author: Id(counting(0x40)),
                    signature: [0xee; 64],
                };
                (entry, hex(&format!("{HEAD} {body_hex} {AUTHOR}")))
            })
            .collect()
    }

    #[test]
    fn golden_signing_bytes_per_variant() {
        let cases = golden();
        assert_eq!(cases.len(), 5);
        for (entry, expected) in cases {
            assert_eq!(entry.signing_bytes(), expected, "{:?}", entry.body);
            let mut stored = expected.clone();
            stored.extend_from_slice(&[0xee; 64]);
            assert_eq!(entry.to_bytes(), stored);
            assert_eq!(LogEntry::from_bytes(&stored), Ok(entry.clone()));
            let digest: [u8; 32] = Sha256::digest(&stored).into();
            assert_eq!(entry.hash(), digest);
        }
    }

    fn every_kind(f: &Fixture) -> Vec<LogEntry> {
        let item = Id::random();
        let mut chain = f.genesis();
        f.append(&mut chain, meta(1, 1));
        f.append(&mut chain, create(item, 1));
        f.append(&mut chain, update(item, 2));
        f.append(&mut chain, delete(item, 3));
        chain
    }

    #[test]
    fn entry_bytes_roundtrip() {
        let f = Fixture::new();
        let chain = every_kind(&f);
        for entry in &chain {
            let decoded = LogEntry::from_bytes(&entry.to_bytes()).unwrap();
            assert_eq!(&decoded, entry);
            assert_eq!(decoded.hash(), entry.hash());
        }
        let decoded: Vec<_> = chain
            .iter()
            .map(|e| LogEntry::from_bytes(&e.to_bytes()).unwrap())
            .collect();
        assert!(f.verify(&decoded).is_ok());
    }

    #[test]
    fn from_bytes_rejects_garbage_and_trailing() {
        const MALFORMED: CoreError = CoreError::Integrity("malformed vault log entry");
        let f = Fixture::new();
        for entry in every_kind(&f) {
            let bytes = entry.to_bytes();

            // Every truncation, and one trailing byte.
            for len in 0..bytes.len() {
                assert_eq!(
                    LogEntry::from_bytes(&bytes[..len]),
                    Err(MALFORMED),
                    "len {len}"
                );
            }
            let mut long = bytes.clone();
            long.push(0);
            assert_eq!(LogEntry::from_bytes(&long), Err(MALFORMED));

            // Flipping any bit of the label, a length prefix or the tag is
            // rejected. Flipping one inside a field still parses but gives a
            // different entry, which encodes back to the flipped bytes.
            for index in 0..bytes.len() {
                for bit in 0..8 {
                    let mut flipped = bytes.clone();
                    flipped[index] ^= 1 << bit;
                    match LogEntry::from_bytes(&flipped) {
                        Ok(decoded) => {
                            assert_ne!(decoded, entry);
                            assert_eq!(decoded.to_bytes(), flipped);
                        }
                        Err(error) => assert_eq!(error, MALFORMED),
                    }
                }
            }
        }

        let genesis = &f.genesis()[0];
        let bytes = genesis.to_bytes();
        // Label starting with the right prefix but a different version.
        let mut other_label = bytes.clone();
        other_label[26] = b'2';
        assert_eq!(LogEntry::from_bytes(&other_label), Err(MALFORMED));
        // Unknown tags.
        let tag_at = 27 + 20 + 12 + 36 + 4;
        assert_eq!(bytes[tag_at], 1);
        for tag in [0u8, 6, 0xff] {
            let mut unknown = bytes.clone();
            unknown[tag_at] = tag;
            assert_eq!(LogEntry::from_bytes(&unknown), Err(MALFORMED));
        }
        // Garbage.
        assert_eq!(LogEntry::from_bytes(&[0xff; 300]), Err(MALFORMED));
        assert_eq!(LogEntry::from_bytes(&[]), Err(MALFORMED));
        // A length prefix that claims more than is there.
        let mut huge = bytes.clone();
        huge[..4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(LogEntry::from_bytes(&huge), Err(MALFORMED));
    }

    /// Every way to change one field of `body`, including its tag.
    fn body_mutations(body: &EntryBody) -> Vec<EntryBody> {
        let flip = |mut bytes: [u8; 32]| {
            bytes[0] ^= 1;
            bytes
        };
        let other_id = |id: ItemId| {
            let mut bytes = id.0;
            bytes[15] ^= 1;
            Id(bytes)
        };
        match *body {
            EntryBody::KeyVersion {
                version,
                commitment,
            } => vec![
                EntryBody::KeyVersion {
                    version: version + 1,
                    commitment,
                },
                EntryBody::KeyVersion {
                    version,
                    commitment: flip(commitment),
                },
                EntryBody::Meta {
                    revision: u64::from(version),
                    key_version: 0,
                    meta_hash: commitment,
                },
            ],
            EntryBody::Meta {
                revision,
                key_version,
                meta_hash,
            } => vec![
                EntryBody::Meta {
                    revision: revision + 1,
                    key_version,
                    meta_hash,
                },
                EntryBody::Meta {
                    revision,
                    key_version: key_version + 1,
                    meta_hash,
                },
                EntryBody::Meta {
                    revision,
                    key_version,
                    meta_hash: flip(meta_hash),
                },
            ],
            EntryBody::ItemCreate {
                item_id,
                revision,
                key_version,
                item_hash,
            }
            | EntryBody::ItemUpdate {
                item_id,
                revision,
                key_version,
                item_hash,
            } => {
                let is_create = matches!(body, EntryBody::ItemCreate { .. });
                let make = |item_id, revision, key_version, item_hash| {
                    if is_create {
                        EntryBody::ItemCreate {
                            item_id,
                            revision,
                            key_version,
                            item_hash,
                        }
                    } else {
                        EntryBody::ItemUpdate {
                            item_id,
                            revision,
                            key_version,
                            item_hash,
                        }
                    }
                };
                let other_kind = if is_create {
                    EntryBody::ItemUpdate {
                        item_id,
                        revision,
                        key_version,
                        item_hash,
                    }
                } else {
                    EntryBody::ItemCreate {
                        item_id,
                        revision,
                        key_version,
                        item_hash,
                    }
                };
                vec![
                    make(other_id(item_id), revision, key_version, item_hash),
                    make(item_id, revision + 1, key_version, item_hash),
                    make(item_id, revision, key_version + 1, item_hash),
                    make(item_id, revision, key_version, flip(item_hash)),
                    other_kind,
                ]
            }
            EntryBody::ItemDelete { item_id, revision } => vec![
                EntryBody::ItemDelete {
                    item_id: other_id(item_id),
                    revision,
                },
                EntryBody::ItemDelete {
                    item_id,
                    revision: revision + 1,
                },
            ],
        }
    }

    #[test]
    fn signing_and_hash_cover_every_field() {
        let f = Fixture::new();
        for entry in every_kind(&f) {
            let mut variants = Vec::new();
            let mut push = |change: &dyn Fn(&mut LogEntry)| {
                let mut changed = entry.clone();
                change(&mut changed);
                variants.push(changed);
            };
            push(&|e| e.vault_id.0[0] ^= 1);
            push(&|e| e.seq += 1);
            push(&|e| e.prev_hash[31] ^= 1);
            push(&|e| e.author.0[15] ^= 1);
            for body in body_mutations(&entry.body) {
                push(&|e| e.body = body.clone());
            }
            let mut seen = vec![entry.signing_bytes()];
            for variant in &variants {
                let bytes = variant.signing_bytes();
                assert!(!seen.contains(&bytes), "{variant:?}");
                seen.push(bytes);
                assert_ne!(variant.hash(), entry.hash());
                // The original signature does not cover the change.
                assert!(
                    verify(
                        &f.keys.public(),
                        LABEL,
                        &refs(&variant.parts()),
                        &entry.signature
                    )
                    .is_err()
                );
            }
            let mut other_signature = entry.clone();
            other_signature.signature[0] ^= 1;
            assert_ne!(other_signature.hash(), entry.hash());
        }
    }

    #[test]
    fn entry_layout_and_hash() {
        let f = Fixture::new();
        let entry = &f.genesis()[0];
        let bytes = entry.to_bytes();
        let signing = entry.signing_bytes();
        assert_eq!(&bytes[..signing.len()], &signing[..]);
        assert_eq!(&bytes[signing.len()..], &entry.signature[..]);
        // label 4+23, vault 4+16, seq 4+8, prev 4+32, tag 4+1,
        // version 4+4, commitment 4+32, author 4+16, signature 64.
        assert_eq!(bytes.len(), 27 + 20 + 12 + 36 + 5 + 8 + 36 + 20 + 64);
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        assert_eq!(entry.hash(), digest);
    }

    #[test]
    #[should_panic(expected = "vault log sequence number overflow")]
    fn new_signed_panics_on_seq_overflow() {
        let f = Fixture::new();
        let mut last = f.genesis().remove(0);
        last.seq = u64::MAX;
        let _ = LogEntry::new_signed(Some(&last), f.vault, key_version(2), f.me, &f.keys);
    }
}
