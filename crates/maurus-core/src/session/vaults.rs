//! Vault operations: create, list, rename, delete.

use maurus_crypto::{Grant, VaultKey, seal_vault_meta, sign_grant};
use sha2::{Digest, Sha256};

use super::items::{insert_item, open_item};
use super::meta::{VaultMeta, check_vault_name, same_name};
use super::verify::{
    Log, VerifiedVault, append, append_all, load_vault, require_vault_rows, vault_key,
};
use super::{KeyCache, Me, Session, StoredVault};
use crate::export::Totals;
use crate::import::PlannedVault;
use crate::{CoreError, EntryBody, Id, ItemV1, Level, Store, Tx, VaultId, VaultRow, WrapRow};

/// The name of the vault `init` creates.
pub(super) const DEFAULT_VAULT: &str = "Personal";

impl Session {
    /// Creates a vault named `name`.
    ///
    /// The vault key starts at version 1 and is wrapped to this account with
    /// a grant at level Manage, signed by this account. The log starts with
    /// the key's commitment (entry 0) and the sealed name (entry 1).
    ///
    /// # Errors
    /// [`CoreError::InvalidInput`] for an invalid name or one a live vault
    /// already has (case-insensitive); [`CoreError::Integrity`] if an existing
    /// vault fails verification.
    pub fn create_vault(&mut self, name: &str) -> Result<VaultId, CoreError> {
        let (store, cache, me) = self.parts();
        create_vault_in(store, &me, cache, name)
    }

    /// The live vaults and their names, sorted by name. Every vault, deleted
    /// ones included, is verified.
    ///
    /// # Errors
    /// [`CoreError::Integrity`] if any vault fails verification.
    pub fn list_vaults(&mut self) -> Result<Vec<(VaultId, String)>, CoreError> {
        let (store, cache, me) = self.parts();
        store.read(|tx| {
            let mut vaults = Vec::new();
            for vault in all_vaults(tx, &me, cache)? {
                if !vault.meta.deleted {
                    vaults.push((vault.id(), vault.meta.name));
                }
            }
            vaults.sort_by(|a, b| {
                a.1.to_lowercase()
                    .cmp(&b.1.to_lowercase())
                    .then(a.0.cmp(&b.0))
            });
            Ok(vaults)
        })
    }

    /// A vault's name and the revision of its metadata, after the whole vault
    /// is verified.
    ///
    /// # Errors
    /// [`CoreError::NotFound`] for a missing or deleted vault;
    /// [`CoreError::Integrity`] if verification fails.
    pub fn get_vault(&mut self, id: VaultId) -> Result<StoredVault, CoreError> {
        let (store, cache, me) = self.parts();
        store.read(|tx| {
            let vault = load_live_vault(tx, &me, cache, id)?;
            Ok(StoredVault {
                revision: meta_revision(&vault)?,
                name: vault.meta.name,
            })
        })
    }

    /// Renames a vault: a new metadata revision, sealed under the latest key
    /// version, and its log entry, in one transaction. Truncating the
    /// write-ahead log afterwards is best effort: once the change is
    /// committed, this returns `Ok`.
    ///
    /// # Errors
    /// [`CoreError::NotFound`] for a missing or deleted vault;
    /// [`CoreError::InvalidInput`] as for [`Session::create_vault`];
    /// [`CoreError::Integrity`] if verification fails.
    pub fn rename_vault(&mut self, id: VaultId, name: &str) -> Result<(), CoreError> {
        check_vault_name(name)?;
        let (store, cache, me) = self.parts();
        store.tx(|tx| {
            let vault = load_live_vault(tx, &me, cache, id)?;
            ensure_unique(tx, &me, cache, name, Some(id))?;
            let meta = VaultMeta {
                name: name.to_owned(),
                deleted: false,
            };
            write_meta(tx, &me, cache, &vault, &meta)
        })?;
        self.truncate_wal();
        Ok(())
    }

    /// Deletes an empty vault, if it is still as read at `revision`
    /// ([`Session::get_vault`]).
    ///
    /// The deletion is a new metadata revision whose sealed content marks the
    /// vault deleted, so it is signed like any other change. The vault row,
    /// its key grant and its log are kept: the log stays verifiable and the
    /// deletion cannot be undone by editing the row. Truncating the
    /// write-ahead log afterwards is best effort: once the change is
    /// committed, this returns `Ok`.
    ///
    /// # Errors
    /// [`CoreError::InvalidInput`]`("vault not empty")` if it holds live
    /// items; [`CoreError::NotFound`] for a missing or deleted vault;
    /// [`CoreError::Changed`] if it was renamed since, checked in the
    /// transaction that writes;
    /// [`CoreError::Integrity`] if verification fails.
    pub fn delete_vault(&mut self, id: VaultId, revision: u64) -> Result<(), CoreError> {
        let (store, cache, me) = self.parts();
        store.tx(|tx| {
            let vault = load_live_vault(tx, &me, cache, id)?;
            if meta_revision(&vault)? != revision {
                return Err(CoreError::Changed);
            }
            if vault.live_items().next().is_some() {
                return Err(CoreError::InvalidInput("vault not empty"));
            }
            let meta = VaultMeta {
                name: vault.meta.name.clone(),
                deleted: true,
            };
            write_meta(tx, &me, cache, &vault, &meta)
        })?;
        self.truncate_wal();
        Ok(())
    }
}

/// One vault, as an import found it. The head covers everything else in it.
#[derive(PartialEq, Eq)]
pub(crate) struct VaultState {
    pub id: VaultId,
    pub name: String,
    pub deleted: bool,
    /// The length of its log, and the hash of the last entry.
    head: (u64, [u8; 32]),
}

impl VaultState {
    fn of(vault: &VerifiedVault) -> Self {
        Self {
            id: vault.id(),
            name: vault.meta.name.clone(),
            deleted: vault.meta.deleted,
            head: (vault.log.len(), *vault.log.head_hash()),
        }
    }
}

/// What an import depends on, all read in one transaction.
pub(crate) struct Present {
    /// Every vault, deleted ones included, in order of their ids.
    pub vaults: Vec<VaultState>,
    /// The titles of all live items.
    pub titles: Vec<String>,
    /// What an export of the live vaults would hold.
    pub totals: Totals,
}

impl Session {
    /// The vaults and titles there are, after everything was verified.
    ///
    /// # Errors
    /// [`CoreError::Integrity`] if any vault fails verification or any item
    /// does not decrypt; [`CoreError::Busy`]; [`CoreError::Io`].
    pub(crate) fn present(&mut self) -> Result<Present, CoreError> {
        let (store, cache, me) = self.parts();
        store.read(|tx| {
            let vaults = all_vaults(tx, &me, cache)?;
            let mut titles = Vec::new();
            let mut totals = Totals::default();
            // A deleted one has no live items.
            for vault in vaults.iter().filter(|vault| !vault.meta.deleted) {
                let before = titles.len();
                for row in vault.live_items() {
                    let item = open_item(cache, vault, row)?;
                    totals.add_item(&item);
                    titles.push(item.title);
                }
                totals.add_vault(&vault.meta.name, titles.len() - before);
            }
            Ok(Present {
                vaults: vaults.iter().map(VaultState::of).collect(),
                titles,
                totals,
            })
        })
    }

    /// Stores `planned` in one transaction, if the vaults are still those of
    /// `state`. The names and items must have been checked for that state.
    ///
    /// Nothing existing is changed: a vault that is filled only gets new items.
    /// The existing vaults are verified once, before anything is written, and
    /// each log that is written once, with all its new entries.
    ///
    /// # Errors
    /// [`CoreError::Changed`] if the state is another one; else as
    /// [`Session::add_item`].
    pub(crate) fn write_vaults(
        &mut self,
        state: &[VaultState],
        planned: &[PlannedVault],
    ) -> Result<(), CoreError> {
        let (store, cache, me) = self.parts();
        let keys = store.tx(|tx| {
            // In order of their ids.
            let present = all_vaults(tx, &me, cache)?;
            let found: Vec<VaultState> = present.iter().map(VaultState::of).collect();
            if found != state {
                return Err(CoreError::Changed);
            }
            let mut keys = Vec::new();
            for plan in planned {
                if let Some(id) = plan.fills_existing {
                    let vault = present
                        .binary_search_by_key(&id, |vault| vault.id())
                        .map(|at| &present[at])
                        .map_err(|_| CoreError::Changed)?;
                    let version = vault.log.latest_key_version();
                    let key = vault_key(cache, id, version, &vault.log)?;
                    let bodies = insert_items(tx, &me, id, version, key, &plan.items)?;
                    append_all(tx, &me, Log::Of(vault), bodies)?;
                } else {
                    let mut new = insert_vault(tx, &me, &plan.new_name)?;
                    new.bodies
                        .extend(insert_items(tx, &me, new.id, 1, &new.key, &plan.items)?);
                    append_all(tx, &me, Log::New(new.id), new.bodies)?;
                    keys.push(((new.id, 1), new.key));
                }
            }
            Ok(keys)
        })?;
        cache.0.extend(keys);
        Ok(())
    }
}

/// [`insert_item`] for each of `items`: their log entries.
fn insert_items(
    tx: &Tx<'_>,
    me: &Me<'_>,
    vault: VaultId,
    key_version: u32,
    key: &VaultKey,
    items: &[ItemV1],
) -> Result<Vec<EntryBody>, CoreError> {
    items
        .iter()
        .map(|item| Ok(insert_item(tx, me, vault, key_version, key, item)?.1))
        .collect()
}

/// [`Session::create_vault`] on parts, so `init` can use it before the
/// session exists.
pub(super) fn create_vault_in(
    store: &mut Store,
    me: &Me<'_>,
    cache: &mut KeyCache,
    name: &str,
) -> Result<VaultId, CoreError> {
    check_vault_name(name)?;
    let (vault_id, key) = store.tx(|tx| {
        ensure_unique(tx, me, cache, name, None)?;
        let new = insert_vault(tx, me, name)?;
        append_all(tx, me, Log::New(new.id), new.bodies)?;
        Ok((new.id, new.key))
    })?;
    cache.0.insert((vault_id, 1), key);
    Ok(vault_id)
}

/// A vault whose rows were stored, but not yet its log.
struct NewVault {
    id: VaultId,
    /// Version 1.
    key: VaultKey,
    /// The first entries of its log: the key's commitment and the name.
    bodies: Vec<EntryBody>,
}

/// Stores the row and the key grant of a new vault. The caller has made sure
/// that no other has the name, and must add the log entries in the same
/// transaction with [`append_all`], alone or with those of items.
fn insert_vault(tx: &Tx<'_>, me: &Me<'_>, name: &str) -> Result<NewVault, CoreError> {
    check_vault_name(name)?;
    let vault_id = Id::random();
    // `put_vault` would replace it.
    if tx.get_vault(vault_id)?.is_some() || !tx.load_log(vault_id)?.is_empty() {
        return Err(CoreError::Integrity("vault id is already in use"));
    }

    let key = VaultKey::generate(vault_id.0, 1);
    let commitment = key.commitment();
    let wrapped = key.wrap_for(&me.id.0, me.public)?;
    let level = Level::Manage;
    let signature = sign_grant(
        me.keys,
        &Grant {
            vault_id: &vault_id.0,
            version: 1,
            member_id: &me.id.0,
            recipient: me.public,
            level: level.as_u8(),
            commitment: &commitment,
            wrapped: &wrapped,
        },
    );

    let meta = VaultMeta {
        name: name.to_owned(),
        deleted: false,
    };
    let sealed_meta = seal_vault_meta(&key, &meta.encode());
    let bodies = vec![
        EntryBody::KeyVersion {
            version: 1,
            commitment,
        },
        EntryBody::Meta {
            revision: 1,
            key_version: 1,
            meta_hash: Sha256::digest(&sealed_meta).into(),
        },
    ];

    tx.put_vault(&VaultRow {
        id: vault_id,
        sealed_meta,
        current_key_version: 1,
        deleted: false,
    })?;
    tx.put_wrap(&WrapRow {
        vault_id,
        key_version: 1,
        member_id: me.id,
        recipient_x25519: me.public.x25519,
        level,
        commitment,
        wrapped,
        signer_id: me.id,
        signature,
    })?;
    Ok(NewVault {
        id: vault_id,
        key,
        bodies,
    })
}

/// Every vault, verified, deleted ones included. Fails if a vault that other
/// rows mention has no row of its own.
pub(super) fn all_vaults(
    tx: &Tx<'_>,
    me: &Me<'_>,
    cache: &mut KeyCache,
) -> Result<Vec<VerifiedVault>, CoreError> {
    require_vault_rows(tx)?;
    tx.list_vaults()?
        .into_iter()
        .map(|row| {
            #[cfg(test)]
            BEFORE_EACH_VAULT.with_borrow_mut(|hook| {
                if let Some(hook) = hook {
                    hook();
                }
            });
            load_vault(tx, me, cache, row.id)
        })
        .collect()
}

#[cfg(test)]
thread_local! {
    /// Runs in [`all_vaults`] before each vault is read, as another process
    /// might.
    pub(crate) static BEFORE_EACH_VAULT: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        std::cell::RefCell::default();
}

/// A verified vault that is not deleted.
pub(super) fn load_live_vault(
    tx: &Tx<'_>,
    me: &Me<'_>,
    cache: &mut KeyCache,
    id: VaultId,
) -> Result<VerifiedVault, CoreError> {
    let vault = load_vault(tx, me, cache, id)?;
    if vault.meta.deleted {
        return Err(CoreError::NotFound);
    }
    Ok(vault)
}

/// Fails if a live vault other than `except` is called `name`.
fn ensure_unique(
    tx: &Tx<'_>,
    me: &Me<'_>,
    cache: &mut KeyCache,
    name: &str,
    except: Option<VaultId>,
) -> Result<(), CoreError> {
    let taken = all_vaults(tx, me, cache)?.into_iter().any(|vault| {
        !vault.meta.deleted && Some(vault.id()) != except && same_name(&vault.meta.name, name)
    });
    if taken {
        return Err(CoreError::InvalidInput(
            "a vault with this name already exists",
        ));
    }
    Ok(())
}

/// The revision of a vault's present metadata.
fn meta_revision(vault: &VerifiedVault) -> Result<u64, CoreError> {
    let state = vault.log.meta();
    state
        .map(|state| state.revision())
        .ok_or(CoreError::Integrity(
            "vault metadata is missing from the log",
        ))
}

/// Stores a new metadata revision of a verified vault, sealed under the latest
/// key version, with its log entry.
fn write_meta(
    tx: &Tx<'_>,
    me: &Me<'_>,
    cache: &KeyCache,
    vault: &VerifiedVault,
    meta: &VaultMeta,
) -> Result<(), CoreError> {
    write_encoded_meta(tx, me, cache, vault, &meta.encode(), meta.deleted)
}

/// [`write_meta`] for metadata that is encoded already.
fn write_encoded_meta(
    tx: &Tx<'_>,
    me: &Me<'_>,
    cache: &KeyCache,
    vault: &VerifiedVault,
    encoded: &[u8],
    deleted: bool,
) -> Result<(), CoreError> {
    let key_version = vault.log.latest_key_version();
    let key = vault_key(cache, vault.id(), key_version, &vault.log)?;
    let sealed_meta = seal_vault_meta(key, encoded);
    let revision = meta_revision(vault)?
        .checked_add(1)
        .ok_or(CoreError::Integrity("vault metadata revision overflow"))?;
    let meta_hash = Sha256::digest(&sealed_meta).into();
    tx.put_vault(&VaultRow {
        sealed_meta,
        deleted,
        ..vault.row.clone()
    })?;
    append(
        tx,
        me,
        vault,
        EntryBody::Meta {
            revision,
            key_version,
            meta_hash,
        },
    )
}

#[cfg(test)]
mod tests {
    use maurus_crypto::KdfParams;
    use secrecy::SecretString;

    use super::*;
    use crate::{DataDir, ItemKind, ItemV1};

    #[test]
    fn deleted_vault_with_live_items_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = DataDir {
            root: tmp.path().join("data"),
        };
        let password = SecretString::from("pw".to_owned());
        let (mut session, _) = Session::init(&dir, &password, KdfParams::MINIMUM).unwrap();
        let id = session.list_vaults().unwrap()[0].0;
        let item = ItemV1 {
            title: "hidden".into(),
            kind: ItemKind::Note,
            notes: String::new().into(),
            fields: Vec::new(),
        };
        let item_id = session.add_item(id, &item).unwrap();

        // A validly signed deletion that skipped the "vault not empty" check.
        let (store, cache, me) = session.parts();
        store
            .tx(|tx| {
                let vault = load_vault(tx, &me, cache, id)?;
                let meta = VaultMeta {
                    name: vault.meta.name.clone(),
                    deleted: true,
                };
                write_meta(tx, &me, cache, &vault, &meta)
            })
            .unwrap();

        const REFUSED: CoreError = CoreError::Integrity("deleted vault still holds items");
        assert_eq!(session.list_vaults().unwrap_err(), REFUSED);
        assert_eq!(session.list_items(None, None).unwrap_err(), REFUSED);
        assert_eq!(session.get_item(item_id).unwrap_err(), REFUSED);
    }

    /// Signed like any other, by a version of mpass that this one does not know.
    #[test]
    fn metadata_of_an_unknown_encoding_is_not_damaged() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = DataDir {
            root: tmp.path().join("data"),
        };
        let password = SecretString::from("pw".to_owned());
        let (mut session, _) = Session::init(&dir, &password, KdfParams::MINIMUM).unwrap();
        let id = session.list_vaults().unwrap()[0].0;
        let item = ItemV1 {
            title: "mine".into(),
            kind: ItemKind::Note,
            notes: String::new().into(),
            fields: Vec::new(),
        };
        let item_id = session.add_item(id, &item).unwrap();
        let (store, cache, me) = session.parts();
        store
            .tx(|tx| {
                let vault = load_vault(tx, &me, cache, id)?;
                write_encoded_meta(tx, &me, cache, &vault, b"\x02\x00newer", false)
            })
            .unwrap();

        const UNKNOWN: CoreError = CoreError::UnsupportedVersion;
        assert_eq!(session.list_vaults().unwrap_err(), UNKNOWN);
        assert_eq!(session.get_vault(id).unwrap_err(), UNKNOWN);
        assert_eq!(session.get_item(item_id).unwrap_err(), UNKNOWN);
        assert_eq!(session.rename_vault(id, "Mine"), Err(UNKNOWN));
        assert_eq!(session.add_item(id, &item).unwrap_err(), UNKNOWN);

        // Whoever edits the database cannot pass damage off as that.
        let execute = |sql: &str| {
            let conn = rusqlite::Connection::open(dir.db_path()).unwrap();
            assert_eq!(conn.execute(sql, []).unwrap(), 1);
        };
        execute("UPDATE items SET revision = 2");
        assert_eq!(
            session.list_vaults().unwrap_err(),
            CoreError::Integrity("item revision does not match the vault log")
        );
        execute("UPDATE items SET revision = 1");
        assert_eq!(session.list_vaults().unwrap_err(), UNKNOWN);
        execute("UPDATE vaults SET sealed_meta = zeroblob(length(sealed_meta))");
        assert_eq!(
            session.list_vaults().unwrap_err(),
            CoreError::Integrity("vault metadata does not match the vault log")
        );
    }
}
