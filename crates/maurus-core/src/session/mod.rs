//! The session: an unlocked account and every operation on its vaults and
//! items (spec §7.1–§7.4a).
//!
//! A [`Session`] holds the account's private keys, the open [`Store`] and the
//! vault keys it has unwrapped. Every read verifies the whole vault before any
//! decrypted data is returned (see `verify`):
//!
//! - the signed vault log chain, with this account as the only author;
//! - that the log extends the head stored by the last verification, so a
//!   rolled-back or forked history is refused;
//! - the vault-key grant (signed by a holder of Manage) and that the
//!   unwrapped key matches the one commitment the log records;
//! - the sealed metadata against the log's `meta_hash`;
//! - every item row against the log: revision, key version, deletion and
//!   [`crate::item_hash`] of both ciphertexts, with no row missing or extra;
//! - that no table mentions a vault whose own row is missing, whenever all
//!   vaults are read or something is not found.
//!
//! Any failure is [`CoreError::Integrity`]. Metadata or an item that passes all
//! of this but has an encoding that this version does not know is
//! [`CoreError::UnsupportedVersion`]. Writes verify first, then store the
//! row, the new signed log entry and the new head in one transaction. An `Err`
//! means the change was not made; once it is committed, the result is `Ok`. The
//! one exception is a disk failure during the commit itself, which leaves the
//! outcome unknown ([`CoreError::OutcomeUnknown`]). Reads write nothing, unless
//! the log has grown past the stored head: then the new head is stored, and if
//! that fails, so does the read.
//!
//! [`CoreError::Integrity`]: crate::CoreError::Integrity
//! [`CoreError::OutcomeUnknown`]: crate::CoreError::OutcomeUnknown
//! [`CoreError::UnsupportedVersion`]: crate::CoreError::UnsupportedVersion
//!
//! The local account is the only member in Phase 1. Places that assume this
//! are marked "Phase 1".

mod account;
pub(crate) mod items;
mod meta;
pub(crate) mod vaults;
mod verify;

use std::collections::BTreeMap;
use std::fmt;

use maurus_crypto::{AccountKeys, PublicIdentity, VaultKey};
use zeroize::{Zeroize, Zeroizing};

pub use account::PasswordChanged;
pub(crate) use meta::MAX_NAME_LEN;
pub use meta::check_vault_name;

use crate::{AccountId, AccountRow, DataDir, ItemId, ItemV1, Store, VaultId};

/// The largest encoded item ([`crate::encode_item`]) accepted, in bytes.
/// Larger items are refused on write, and stored content larger than the
/// sealed size of such an item is refused on read before it is hashed or
/// decrypted.
pub const MAX_ITEM_PLAINTEXT: usize = 1024 * 1024;
/// Said of an item larger than [`MAX_ITEM_PLAINTEXT`].
pub(crate) const ITEM_TOO_LARGE: &str = "item is too large";

/// XChaCha20-Poly1305 nonce and tag around every sealed value.
pub(crate) const SEAL_OVERHEAD: usize = 24 + 16;
/// The padded size of [`MAX_ITEM_PLAINTEXT`] bytes: `4 + 1 MiB` rounded up to
/// the next multiple of 64 KiB (see `maurus_crypto` padding).
const MAX_PADDED_ITEM: usize = MAX_ITEM_PLAINTEXT + 64 * 1024;
/// The largest `sealed_content` ever written.
const MAX_SEALED_CONTENT: usize = MAX_PADDED_ITEM + SEAL_OVERHEAD;
/// A sealed item key: a 32-byte key plus nonce and tag.
const SEALED_ITEM_KEY_LEN: usize = 32 + SEAL_OVERHEAD;
/// The largest `sealed_meta` read: one 64 KiB padding bucket, far above any
/// valid vault name.
const MAX_SEALED_META: usize = 64 * 1024 + SEAL_OVERHEAD;

/// An unlocked account. Holds private keys: they are wiped when it is
/// dropped, and `Debug` does not print them.
pub struct Session {
    /// The checked data directory (canonical root).
    dir: DataDir,
    account_id: AccountId,
    /// The account as it was at unlock, or as this session last stored it.
    account: AccountRow,
    keys: AccountKeys,
    public: PublicIdentity,
    /// SHA-256 of the Secret Key's display form read at unlock, to notice a
    /// replaced `secret-key` file.
    secret_key_hash: Zeroizing<[u8; 32]>,
    store: Store,
    vault_keys: KeyCache,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("account_id", &self.account_id)
            .field("keys", &format_args!("[REDACTED]"))
            .finish_non_exhaustive()
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // Both wipe themselves when dropped anyway; done here explicitly so
        // the order does not depend on field declaration.
        self.vault_keys.0.clear();
        self.keys.zeroize();
    }
}

/// Vault keys unwrapped from a verified grant, by vault and key version.
/// It only saves the HPKE unwrap: every load verifies the grant again, and a
/// cached key is used only while its commitment matches the verified log.
#[derive(Default)]
struct KeyCache(BTreeMap<(VaultId, u32), VaultKey>);

/// The local account, as the verification and write helpers need it.
struct Me<'a> {
    id: AccountId,
    keys: &'a AccountKeys,
    public: &'a PublicIdentity,
}

impl Session {
    /// The account's id.
    #[must_use]
    pub fn account_id(&self) -> AccountId {
        self.account_id
    }

    /// The account's public keys.
    #[must_use]
    pub fn public_identity(&self) -> &PublicIdentity {
        &self.public
    }

    /// Truncates the write-ahead log after a committed change, so superseded
    /// ciphertext does not linger there. Best effort: the change stands even
    /// if another connection prevents it, so a failure must not look like a
    /// failed change. Returns whether it worked.
    fn truncate_wal(&mut self) -> bool {
        self.store.checkpoint().is_ok()
    }

    /// [`Store::limit_pages`].
    #[cfg(test)]
    pub(crate) fn limit_pages(&self, more: i64) {
        self.store.limit_pages(more);
    }

    /// Splits the session into the store, the cache and the account, so a
    /// transaction closure can borrow all three.
    fn parts(&mut self) -> (&mut Store, &mut KeyCache, Me<'_>) {
        let me = Me {
            id: self.account_id,
            keys: &self.keys,
            public: &self.public,
        };
        (&mut self.store, &mut self.vault_keys, me)
    }
}

/// An item as it was read. Its `Debug` prints no secrets.
#[derive(Debug, Clone)]
pub struct StoredItem {
    /// The item.
    pub item: ItemV1,
    /// The vault that holds it.
    pub vault: VaultId,
    /// Which state of the item this is. Pass it to [`Session::update_item`] or
    /// [`Session::delete_item`], which refuse if it is no longer the latest.
    pub revision: u64,
}

/// A vault as it was read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredVault {
    /// Its name.
    pub name: String,
    /// Which state of the name this is. Pass it to [`Session::delete_vault`],
    /// which refuses if it is no longer the latest.
    pub revision: u64,
}

/// What a listing shows of an item. Never holds the password or any other
/// secret field.
///
/// `Debug` shows only the ids and title, following the item redaction policy:
/// user names and addresses are left out.
#[derive(Clone, PartialEq, Eq)]
pub struct ItemSummary {
    /// The item.
    pub id: ItemId,
    /// Its vault.
    pub vault: VaultId,
    /// Its title.
    pub title: String,
    /// The user name of a login.
    pub username: Option<String>,
    /// The addresses of a login.
    pub urls: Vec<String>,
}

impl fmt::Debug for ItemSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            id,
            vault,
            title,
            username,
            urls,
        } = self;
        f.debug_struct("ItemSummary")
            .field("id", id)
            .field("vault", vault)
            .field("title", title)
            .field("username", &username.as_ref().map(|_| "[REDACTED]"))
            .field("urls", &format_args!("[{} redacted]", urls.len()))
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use maurus_crypto::{ItemKey, VaultKey, seal_content};

    use super::*;

    #[test]
    fn max_sealed_content_is_the_sealed_size_of_the_largest_item() {
        let vk = VaultKey::generate([1; 16], 1);
        let ik = ItemKey::generate(*vk.vault_id(), [2; 16]);
        let sealed = seal_content(&ik, 1, &vec![0; MAX_ITEM_PLAINTEXT]);
        assert_eq!(sealed.len(), MAX_SEALED_CONTENT);
    }

    #[test]
    fn summary_debug_redacts_username_and_urls() {
        let summary = ItemSummary {
            id: crate::Id([1; 16]),
            vault: crate::Id([2; 16]),
            title: "Bank".into(),
            username: Some("alice".into()),
            urls: vec!["https://bank.example".into()],
        };
        let debug = format!("{summary:?}");
        assert!(debug.contains("Bank"));
        assert!(!debug.contains("alice"));
        assert!(!debug.contains("bank.example"));
    }
}
