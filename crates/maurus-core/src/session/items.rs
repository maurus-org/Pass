//! Item operations: add, update, delete, get, list.

use std::cmp::Ordering;

use maurus_crypto::{ItemKey, VaultKey, open_content, open_item_key, seal_content, seal_item_key};
use zeroize::Zeroizing;

use super::vaults::{all_vaults, load_live_vault};
use super::verify::{VerifiedVault, append, load_vault, require_vault_rows, vault_key};
use super::{ITEM_TOO_LARGE, ItemSummary, KeyCache, MAX_ITEM_PLAINTEXT, Me, Session, StoredItem};
use crate::model::{Counts, check_counts, check_item, check_values};
use crate::{
    CoreError, EntryBody, Id, ItemId, ItemKind, ItemRow, ItemV1, Tx, VaultId, decode_item,
    encode_item, item_hash,
};

/// Said of an id by which an item cannot be told from another one.
pub(crate) const SAME_ID_TWICE: CoreError =
    CoreError::Integrity("two items in different vaults have the same id");

impl Session {
    /// Adds `item` to `vault`: the item row and its `ItemCreate` log entry in
    /// one transaction, under a fresh item key sealed with the latest vault
    /// key version.
    ///
    /// # Errors
    /// [`CoreError::InvalidInput`] if [`check_item`] refuses the item, or the
    /// encoded item exceeds [`MAX_ITEM_PLAINTEXT`]; [`CoreError::NotFound`] for
    /// a missing or deleted vault; [`CoreError::Integrity`] if the vault fails
    /// verification.
    pub fn add_item(&mut self, vault: VaultId, item: &ItemV1) -> Result<ItemId, CoreError> {
        check_item(item)?;
        self.add_item_unchecked(vault, item)
    }

    /// [`Session::add_item`] without [`check_item`], as earlier versions stored
    /// items.
    pub(crate) fn add_item_unchecked(
        &mut self,
        vault: VaultId,
        item: &ItemV1,
    ) -> Result<ItemId, CoreError> {
        let (store, cache, me) = self.parts();
        store.tx(|tx| {
            let verified = load_live_vault(tx, &me, cache, vault)?;
            let key_version = verified.log.latest_key_version();
            let vault_key = vault_key(cache, vault, key_version, &verified.log)?;
            let (item_id, body) = insert_item(tx, &me, vault, key_version, vault_key, item)?;
            append(tx, &me, &verified, body)?;
            Ok(item_id)
        })
    }

    /// Replaces the content of the item read at `revision`: revision + 1, sealed with a fresh nonce,
    /// and an `ItemUpdate` log entry, in one transaction.
    ///
    /// The item key is kept while the item's key version is the vault's
    /// latest. After a key rotation (not possible in Phase 1) a fresh item
    /// key is generated and sealed under the latest version, so nothing new
    /// is readable with a superseded vault key.
    ///
    /// Truncating the write-ahead log afterwards is best effort: once the
    /// update is committed, this returns `Ok`.
    ///
    /// An item stored before there were limits on the number of its fields and
    /// addresses may keep more than they allow, but not get even more.
    ///
    /// # Errors
    /// As [`Session::add_item`]; [`CoreError::NotFound`] for a missing or
    /// deleted item; [`CoreError::Changed`] if it is no longer at `revision`,
    /// checked in the transaction that writes.
    pub fn update_item(
        &mut self,
        id: ItemId,
        revision: u64,
        item: &ItemV1,
    ) -> Result<(), CoreError> {
        check_values(item)?;
        let plaintext = encode_checked(item)?;
        let (store, cache, me) = self.parts();
        store.tx(|tx| {
            let (verified, row) = load_item_at(tx, &me, cache, id, revision)?;
            let stored = open_item(cache, &verified, &row)?;
            check_counts(Counts::of(&stored), Counts::of(item))?;
            let vault = verified.id();
            let revision = next_revision(&row)?;
            let key_version = verified.log.latest_key_version();
            let (item_key, sealed_item_key) = if row.key_version == key_version {
                let vault_key = vault_key(cache, vault, key_version, &verified.log)?;
                let item_key = open_item_key(vault_key, &id.0, &row.sealed_item_key)
                    .map_err(|_| CoreError::Integrity("item does not decrypt"))?;
                (item_key, row.sealed_item_key.clone())
            } else {
                let vault_key = vault_key(cache, vault, key_version, &verified.log)?;
                let item_key = ItemKey::generate(vault.0, id.0);
                let sealed = seal_item_key(vault_key, &item_key)?;
                (item_key, sealed)
            };
            let sealed_content = seal_content(&item_key, revision, &plaintext);
            let hash = item_hash(&sealed_item_key, &sealed_content);
            tx.put_item(&ItemRow {
                revision,
                key_version,
                sealed_item_key,
                sealed_content,
                author_id: me.id,
                ..row
            })?;
            append(
                tx,
                &me,
                &verified,
                EntryBody::ItemUpdate {
                    item_id: id,
                    revision,
                    key_version,
                    item_hash: hash,
                },
            )
        })?;
        self.truncate_wal();
        Ok(())
    }

    /// Deletes the item read at `revision`: the row becomes a tombstone (revision + 1, sealed key
    /// and content emptied) and an `ItemDelete` entry is logged, in one
    /// transaction. Then the write-ahead log is truncated, so the old
    /// ciphertext does not linger there. That last step is best effort: once
    /// the deletion is committed, this returns `Ok`.
    ///
    /// # Errors
    /// [`CoreError::NotFound`] for a missing or deleted item;
    /// [`CoreError::Changed`] if it is no longer at `revision`, checked in the
    /// transaction that writes;
    /// [`CoreError::Integrity`] if its vault fails verification, or if the
    /// item's row is missing from a vault whose log records it;
    /// [`CoreError::Busy`] if another process keeps the database locked.
    /// Nothing was deleted then.
    pub fn delete_item(&mut self, id: ItemId, revision: u64) -> Result<(), CoreError> {
        let (store, cache, me) = self.parts();
        store.tx(|tx| {
            let (verified, row) = load_item_at(tx, &me, cache, id, revision)?;
            let revision = next_revision(&row)?;
            tx.put_item(&ItemRow {
                revision,
                sealed_item_key: Vec::new(),
                sealed_content: Vec::new(),
                author_id: me.id,
                deleted: true,
                ..row
            })?;
            append(
                tx,
                &me,
                &verified,
                EntryBody::ItemDelete {
                    item_id: id,
                    revision,
                },
            )
        })?;
        self.truncate_wal();
        Ok(())
    }

    /// The item, its vault and its revision, after the whole vault is verified.
    ///
    /// # Errors
    /// [`CoreError::NotFound`] for a missing or deleted item;
    /// [`CoreError::Integrity`] if its vault fails verification or the item
    /// does not decrypt to a valid item; [`CoreError::UnsupportedVersion`] if
    /// a newer version of this program wrote it.
    pub fn get_item(&mut self, id: ItemId) -> Result<StoredItem, CoreError> {
        let (store, cache, me) = self.parts();
        store.read(|tx| {
            let (verified, row) = load_live_item(tx, &me, cache, id)?;
            Ok(StoredItem {
                item: open_item(cache, &verified, &row)?,
                vault: row.vault_id,
                revision: row.revision,
            })
        })
    }

    /// Summaries of the live items of `vault`, or of every live vault, whose
    /// title, user name or an address contains `query` (case-insensitive),
    /// sorted by title. Every vault listed is verified first. Never returns a
    /// password or other secret field.
    ///
    /// # Errors
    /// [`CoreError::NotFound`] for a missing or deleted vault;
    /// [`CoreError::Integrity`] if a vault fails verification.
    pub fn list_items(
        &mut self,
        vault: Option<VaultId>,
        query: Option<&str>,
    ) -> Result<Vec<ItemSummary>, CoreError> {
        let query = query.map(str::to_lowercase);
        let (store, cache, me) = self.parts();
        store.read(|tx| {
            require_vault_rows(tx)?;
            let vaults = match vault {
                Some(id) => vec![load_live_vault(tx, &me, cache, id)?],
                None => {
                    let mut vaults = all_vaults(tx, &me, cache)?;
                    vaults.retain(|vault| !vault.meta.deleted);
                    vaults
                }
            };
            let mut found = Vec::new();
            for verified in &vaults {
                for row in verified.live_items() {
                    let item = open_item(cache, verified, row)?;
                    let summary = summarize(row.id, verified.id(), item);
                    if query.as_deref().is_none_or(|q| matches(&summary, q)) {
                        found.push(summary);
                    }
                }
            }
            found.sort_by(|a, b| {
                a.title
                    .to_lowercase()
                    .cmp(&b.title.to_lowercase())
                    .then(a.id.cmp(&b.id))
            });
            Ok(found)
        })
    }

    /// The live vaults, by name, with all their live items, for an export.
    /// Every vault is verified, deleted ones included, and all are read in one
    /// transaction. Sorted by name and title. With the ids of the items, in the
    /// same order.
    ///
    /// # Errors
    /// [`CoreError::Integrity`] if any vault fails verification or any item
    /// does not decrypt; [`CoreError::Busy`]; [`CoreError::Io`].
    pub(crate) fn live_vaults(&mut self) -> Result<LiveVaults, CoreError> {
        let (store, cache, me) = self.parts();
        store.read(|tx| {
            let mut vaults = all_vaults(tx, &me, cache)?;
            vaults.retain(|vault| !vault.meta.deleted);
            vaults.sort_by(|a, b| {
                ignoring_case(&a.meta.name, &b.meta.name).then(a.id().cmp(&b.id()))
            });
            let mut found = LiveVaults {
                vaults: Vec::with_capacity(vaults.len()),
                ids: Vec::with_capacity(vaults.len()),
            };
            for vault in vaults {
                // Already in order of their ids, which the sort keeps.
                let mut items = vault
                    .live_items()
                    .map(|row| Ok((open_item(cache, &vault, row)?, row.id)))
                    .collect::<Result<Vec<_>, CoreError>>()?;
                items.sort_by(|(a, _), (b, _)| ignoring_case(&a.title, &b.title));
                let (items, ids) = items.into_iter().unzip();
                found.vaults.push((vault.meta.name, items));
                found.ids.push(ids);
            }
            Ok(found)
        })
    }
}

/// [`encode_item`], if the item is not too large to be stored.
fn encode_checked(item: &ItemV1) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let plaintext = encode_item(item);
    if plaintext.len() > MAX_ITEM_PLAINTEXT {
        return Err(CoreError::InvalidInput(ITEM_TOO_LARGE));
    }
    Ok(plaintext)
}

/// Stores `item` as a new one of `vault`, under a fresh item key sealed with
/// `vault_key`, the latest one. The caller must add the log entry returned to the
/// vault's log in the same transaction; that fails if the log knows the id.
pub(super) fn insert_item(
    tx: &Tx<'_>,
    me: &Me<'_>,
    vault: VaultId,
    key_version: u32,
    vault_key: &VaultKey,
    item: &ItemV1,
) -> Result<(ItemId, EntryBody), CoreError> {
    let plaintext = encode_checked(item)?;
    let item_id = Id::random();
    // `put_item` would replace it in this vault, and in another one it would make
    // both items impossible to find by their id.
    if !tx.vaults_with_item(item_id)?.is_empty() {
        return Err(CoreError::Integrity("item id is already in use"));
    }
    let body = insert_encoded(tx, me, vault, item_id, key_version, vault_key, &plaintext)?;
    Ok((item_id, body))
}

/// [`insert_item`] for an item that is already encoded and has an id.
fn insert_encoded(
    tx: &Tx<'_>,
    me: &Me<'_>,
    vault: VaultId,
    item_id: ItemId,
    key_version: u32,
    vault_key: &VaultKey,
    plaintext: &[u8],
) -> Result<EntryBody, CoreError> {
    let item_key = ItemKey::generate(vault.0, item_id.0);
    let sealed_item_key = seal_item_key(vault_key, &item_key)?;
    let sealed_content = seal_content(&item_key, 1, plaintext);
    let body = EntryBody::ItemCreate {
        item_id,
        revision: 1,
        key_version,
        item_hash: item_hash(&sealed_item_key, &sealed_content),
    };
    tx.put_item(&ItemRow {
        id: item_id,
        vault_id: vault,
        revision: 1,
        key_version,
        sealed_item_key,
        sealed_content,
        author_id: me.id,
        deleted: false,
    })?;
    Ok(body)
}

/// What [`Session::live_vaults`] returns.
pub(crate) struct LiveVaults {
    pub vaults: Vec<(String, Vec<ItemV1>)>,
    /// The id of each item.
    pub ids: Vec<Vec<ItemId>>,
}

/// Compares in lower case, without making copies.
fn ignoring_case(a: &str, b: &str) -> Ordering {
    a.chars()
        .flat_map(char::to_lowercase)
        .cmp(b.chars().flat_map(char::to_lowercase))
}

/// The verified vault of item `id` and the item's row, if it is live.
///
/// Without a row the item is only [`CoreError::NotFound`] if no vault's log
/// records it.
///
/// Phase 1: only this account writes, and never gives two items the same id, so
/// one that is in two vaults is [`CoreError::Integrity`]. Which one is meant
/// must not be guessed.
fn load_live_item(
    tx: &Tx<'_>,
    me: &Me<'_>,
    cache: &mut KeyCache,
    id: ItemId,
) -> Result<(VerifiedVault, ItemRow), CoreError> {
    let vault = match tx.vaults_with_item(id)?[..] {
        [] => {
            // Fails with Integrity if a log records an item that has no row, so
            // a withheld item is never reported as one that does not exist.
            all_vaults(tx, me, cache)?;
            return Err(CoreError::NotFound);
        }
        [vault] => vault,
        _ => return Err(SAME_ID_TWICE),
    };
    let verified = load_vault(tx, me, cache, vault)?;
    // The row as verified with its vault, read in the same transaction.
    let row = verified
        .items
        .get(&id)
        .cloned()
        .ok_or(CoreError::Integrity(
            "item is not recorded in the vault log",
        ))?;
    if row.deleted || verified.meta.deleted {
        return Err(CoreError::NotFound);
    }
    Ok((verified, row))
}

/// [`load_live_item`], if the item is still at `revision`.
fn load_item_at(
    tx: &Tx<'_>,
    me: &Me<'_>,
    cache: &mut KeyCache,
    id: ItemId,
    revision: u64,
) -> Result<(VerifiedVault, ItemRow), CoreError> {
    let (verified, row) = load_live_item(tx, me, cache, id)?;
    if row.revision != revision {
        return Err(CoreError::Changed);
    }
    Ok((verified, row))
}

fn next_revision(row: &ItemRow) -> Result<u64, CoreError> {
    row.revision
        .checked_add(1)
        .ok_or(CoreError::Integrity("item revision overflow"))
}

/// Decrypts a row that [`load_vault`] verified. The plaintext stays in wiped
/// memory until it is decoded.
pub(super) fn open_item(
    cache: &KeyCache,
    vault: &VerifiedVault,
    row: &ItemRow,
) -> Result<ItemV1, CoreError> {
    const UNREADABLE: CoreError = CoreError::Integrity("item does not decrypt");
    let vault_key = vault_key(cache, vault.id(), row.key_version, &vault.log)?;
    let item_key =
        open_item_key(vault_key, &row.id.0, &row.sealed_item_key).map_err(|_| UNREADABLE)?;
    let plaintext =
        open_content(&item_key, row.revision, &row.sealed_content).map_err(|_| UNREADABLE)?;
    decode_item(plaintext.expose()).map_err(|error| match error {
        // It is what its author signed, so it is not damaged.
        CoreError::UnsupportedVersion => error,
        _ => CoreError::Integrity("item content is malformed"),
    })
}

/// The listing fields of an item. The item, with its secrets, is dropped
/// (and wiped) here.
fn summarize(id: ItemId, vault: VaultId, item: ItemV1) -> ItemSummary {
    let (username, urls) = match &item.kind {
        ItemKind::Login { username, urls, .. } => (Some(username.clone()), urls.clone()),
        ItemKind::Note => (None, Vec::new()),
    };
    ItemSummary {
        id,
        vault,
        title: item.title.clone(),
        username,
        urls,
    }
}

/// Case-insensitive substring match on title, user name and addresses.
/// `query` is already lower-case.
fn matches(summary: &ItemSummary, query: &str) -> bool {
    summary.title.to_lowercase().contains(query)
        || summary
            .username
            .as_ref()
            .is_some_and(|name| name.to_lowercase().contains(query))
        || summary
            .urls
            .iter()
            .any(|url| url.to_lowercase().contains(query))
}

#[cfg(test)]
mod tests {
    use maurus_crypto::KdfParams;
    use secrecy::SecretString;

    use super::*;
    use crate::DataDir;

    fn session() -> (tempfile::TempDir, Session, VaultId) {
        let tmp = tempfile::tempdir().unwrap();
        let dir = DataDir {
            root: tmp.path().join("data"),
        };
        let password = SecretString::from("pw".to_owned());
        let (mut session, _) = Session::init(&dir, &password, KdfParams::MINIMUM).unwrap();
        let vault = session.list_vaults().unwrap()[0].0;
        (tmp, session, vault)
    }

    fn note(title: &str) -> ItemV1 {
        ItemV1 {
            title: title.to_owned(),
            kind: ItemKind::Note,
            notes: String::new().into(),
            fields: Vec::new(),
        }
    }

    /// Adds an item, signed like any other, with an id and an encoding of the
    /// test's choice.
    fn add_encoded(session: &mut Session, vault: VaultId, id: ItemId, plaintext: &[u8]) {
        let (store, cache, me) = session.parts();
        store
            .tx(|tx| {
                let verified = load_live_vault(tx, &me, cache, vault)?;
                let key = vault_key(cache, vault, 1, &verified.log)?;
                let body = insert_encoded(tx, &me, vault, id, 1, key, plaintext)?;
                append(tx, &me, &verified, body)
            })
            .unwrap();
    }

    /// Both are signed, so each vault alone is in order.
    #[test]
    fn item_id_in_two_vaults_is_never_guessed() {
        let (_tmp, mut session, first) = session();
        let second = session.create_vault("Work").unwrap();
        let id = session.add_item(first, &note("mine")).unwrap();
        add_encoded(&mut session, second, id, &encode_item(&note("other")));

        // Neither has taken the place of the other.
        let listed = session.list_items(None, None).unwrap();
        let listed: Vec<_> = listed.iter().map(|i| (i.vault, &*i.title)).collect();
        assert_eq!(listed, [(first, "mine"), (second, "other")]);

        assert_eq!(session.get_item(id).unwrap_err(), SAME_ID_TWICE);
        let changed = note("changed");
        assert_eq!(session.update_item(id, 1, &changed), Err(SAME_ID_TWICE));
        assert_eq!(session.delete_item(id, 1), Err(SAME_ID_TWICE));
        let prefix = &id.to_string()[..8];
        assert_eq!(session.resolve_item(prefix), Err(SAME_ID_TWICE));
        let titles: Vec<_> = session.list_items(None, None).unwrap();
        assert_eq!(titles.len(), 2);
        assert!(titles.iter().all(|item| item.title != "changed"));
    }

    #[test]
    fn item_of_an_unknown_encoding_is_not_damaged() {
        let (_tmp, mut session, vault) = session();
        let mut newer = encode_item(&note("newer"));
        newer[0] = 2;
        let id = Id([7; 16]);
        add_encoded(&mut session, vault, id, &newer);
        const UNKNOWN: CoreError = CoreError::UnsupportedVersion;
        assert_eq!(session.get_item(id).unwrap_err(), UNKNOWN);
        assert_eq!(session.list_items(None, None).unwrap_err(), UNKNOWN);
        assert_eq!(session.update_item(id, 1, &note("x")), Err(UNKNOWN));
        // It can still be deleted.
        session.delete_item(id, 1).unwrap();
        assert!(session.list_items(None, None).unwrap().is_empty());

        // With the known version byte, anything else wrong is damage.
        add_encoded(&mut session, vault, Id([8; 16]), &[1, 0xff]);
        assert_eq!(
            session.list_items(None, None).unwrap_err(),
            CoreError::Integrity("item content is malformed")
        );
    }
}
