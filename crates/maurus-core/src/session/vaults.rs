//! Vault operations: create, list, rename, delete.

use maurus_crypto::{Grant, VaultKey, seal_vault_meta, sign_grant};
use sha2::{Digest, Sha256};

use super::meta::{VaultMeta, check_vault_name, same_name};
use super::verify::{VerifiedVault, append, load_vault, require_vault_rows, vault_key};
use super::{KeyCache, Me, Session, StoredVault};
use crate::{
    CoreError, EntryBody, Id, Level, LogEntry, Store, Tx, VaultId, VaultRow, WrapRow, verify_chain,
};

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
        store.tx(|tx| {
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
        store.tx(|tx| {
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
        let vault_id = Id::random();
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
        let first = LogEntry::new_signed(
            None,
            vault_id,
            EntryBody::KeyVersion {
                version: 1,
                commitment,
            },
            me.id,
            me.keys,
        );
        let second = LogEntry::new_signed(
            Some(&first),
            vault_id,
            EntryBody::Meta {
                revision: 1,
                key_version: 1,
                meta_hash: Sha256::digest(&sealed_meta).into(),
            },
            me.id,
            me.keys,
        );
        let entries = [first, second];
        let log = verify_chain(
            &entries,
            vault_id,
            |author| (*author == me.id).then(|| me.public.clone()),
            |entry, _| entry.author == me.id,
        )?;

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
        for entry in &entries {
            tx.append_log(vault_id, entry.seq, &entry.to_bytes())?;
        }
        tx.put_head(vault_id, log.len(), log.head_hash())?;
        Ok((vault_id, key))
    })?;
    cache.0.insert((vault_id, 1), key);
    Ok(vault_id)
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
    let key_version = vault.log.latest_key_version();
    let key = vault_key(cache, vault.id(), key_version, &vault.log)?;
    let sealed_meta = seal_vault_meta(key, &meta.encode());
    let revision = meta_revision(vault)?
        .checked_add(1)
        .ok_or(CoreError::Integrity("vault metadata revision overflow"))?;
    let meta_hash = Sha256::digest(&sealed_meta).into();
    tx.put_vault(&VaultRow {
        sealed_meta,
        deleted: meta.deleted,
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
}
