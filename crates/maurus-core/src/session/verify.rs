//! Verification of a whole vault before anything in it is decrypted or
//! changed. See the module documentation of `session` for the checks.

use std::collections::{BTreeMap, BTreeSet};

use maurus_crypto::{Grant, VaultKey, open_vault_meta, verify_grant};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use super::meta::VaultMeta;
use super::{KeyCache, MAX_SEALED_CONTENT, MAX_SEALED_META, Me, SEALED_ITEM_KEY_LEN};
use crate::vault_log::ItemState;
use crate::{
    CoreError, EntryBody, ItemId, ItemRow, Level, LogEntry, Tx, VaultId, VaultRow, VerifiedLog,
    WrapRow, item_hash, verify_chain,
};

/// A vault that passed every check, as of one transaction.
pub(super) struct VerifiedVault {
    pub row: VaultRow,
    /// The decoded log entries, in order; the last one is what a write
    /// follows.
    pub entries: Vec<LogEntry>,
    pub log: VerifiedLog,
    pub meta: VaultMeta,
    /// Every item row of the vault, deleted ones included; each matches the
    /// log.
    pub items: BTreeMap<ItemId, ItemRow>,
}

impl VerifiedVault {
    pub fn id(&self) -> VaultId {
        self.row.id
    }

    /// The items that are not deleted.
    pub fn live_items(&self) -> impl Iterator<Item = &ItemRow> {
        self.items.values().filter(|row| !row.deleted)
    }
}

/// Fails if any table mentions a vault that has no `vaults` row: the row was
/// removed, and the vault would silently disappear from a listing.
pub(super) fn require_vault_rows(tx: &Tx<'_>) -> Result<(), CoreError> {
    if tx.has_rows_without_vault()? {
        return Err(CoreError::Integrity("a vault row is missing"));
    }
    Ok(())
}

/// Loads and verifies vault `vault_id` inside `tx`, and records its log head.
///
/// The stored head is local and unauthenticated. It catches a log that was
/// rolled back or truncated on its own, but someone who can edit the whole
/// database can replace the log, the rows and the head together with an older
/// consistent copy, or remove every trace of a vault (spec §9a).
///
/// # Errors
/// [`CoreError::NotFound`] if there is no trace of such a vault (deleted ones
/// are returned, marked in `meta`); [`CoreError::Integrity`] if any check
/// fails, or if the row is missing while other rows still mention a vault
/// without one; [`CoreError::UnsupportedVersion`] if the checks pass, but the
/// metadata has an encoding that is not known.
pub(super) fn load_vault(
    tx: &Tx<'_>,
    me: &Me<'_>,
    cache: &mut KeyCache,
    vault_id: VaultId,
) -> Result<VerifiedVault, CoreError> {
    let Some(row) = tx.get_vault(vault_id)? else {
        require_vault_rows(tx)?;
        return Err(CoreError::NotFound);
    };

    // (a) The signed chain, with this account as the only known author.
    let entries = tx
        .load_log(vault_id)?
        .iter()
        .map(|(seq, bytes)| {
            let entry = LogEntry::from_bytes(bytes)?;
            // The column is not signed, but says where the next entry goes.
            if *seq != entry.seq {
                return Err(CoreError::Integrity(
                    "position of a vault log entry does not match the entry",
                ));
            }
            Ok(entry)
        })
        .collect::<Result<Vec<_>, CoreError>>()?;
    let log = verify_chain(
        &entries,
        vault_id,
        |author| (*author == me.id).then(|| me.public.clone()),
        // Phase 1: only the local account writes.
        |entry, _| entry.author == me.id,
    )?;

    // (b) It must extend the head stored last time. Every vault gets a head
    // when it is created, so a missing one is tampering too.
    let head = tx.get_head(vault_id)?.ok_or(CoreError::Integrity(
        "vault history was rolled back or forked (no stored head)",
    ))?;
    // Every log extends an empty one, so a head of length 0 would switch the
    // check off. None is ever stored.
    if head.len == 0 {
        return Err(CoreError::Integrity("stored vault head is empty"));
    }
    if !log.extends(head.len, &head.head) {
        return Err(CoreError::Integrity(
            "vault history was rolled back or forked",
        ));
    }
    // Never move the stored head backwards.
    if log.len() > head.len {
        tx.put_head(vault_id, log.len(), log.head_hash())?;
    }

    if row.current_key_version != log.latest_key_version() {
        return Err(CoreError::Integrity(
            "vault key version does not match the vault log",
        ));
    }

    // (c) The grant of every key version in use: for the metadata, for live
    // items and, for writes, the latest.
    let meta_state = *log
        .meta()
        .ok_or(CoreError::Integrity("vault has no metadata in its log"))?;
    let versions: BTreeSet<u32> = log
        .items()
        .values()
        .filter(|item| !item.is_deleted())
        .map(ItemState::key_version)
        .chain([meta_state.key_version(), log.latest_key_version()])
        .collect();
    for version in versions {
        verify_key(tx, me, cache, vault_id, version, &log)?;
    }

    // (d) The metadata, hashed before it is opened.
    if row.sealed_meta.len() > MAX_SEALED_META {
        return Err(CoreError::Integrity("vault metadata is too large"));
    }
    let meta_hash: [u8; 32] = Sha256::digest(&row.sealed_meta).into();
    if !bool::from(meta_hash.ct_eq(meta_state.meta_hash())) {
        return Err(CoreError::Integrity(
            "vault metadata does not match the vault log",
        ));
    }
    let meta_key = vault_key(cache, vault_id, meta_state.key_version(), &log)?;
    let opened = open_vault_meta(meta_key, &row.sealed_meta)
        .map_err(|_| CoreError::Integrity("vault metadata does not decrypt"))?;

    // (e) Every item row against the log, and the log against the rows.
    let mut items = BTreeMap::new();
    for item in tx.list_items(Some(vault_id))? {
        let state = log.item(&item.id).ok_or(CoreError::Integrity(
            "item is not recorded in the vault log",
        ))?;
        check_item(&item, state, me)?;
        items.insert(item.id, item);
    }
    if items.len() != log.items().len() {
        return Err(CoreError::Integrity(
            "item recorded in the vault log is missing",
        ));
    }

    // (f) What the metadata says. Last, so that metadata of a version that is
    // not known here does not keep any damage from being noticed.
    let meta = VaultMeta::decode(opened.expose())?;
    if meta.deleted != row.deleted {
        return Err(CoreError::Integrity(
            "vault deletion does not match the vault log",
        ));
    }
    // `delete_vault` refuses a vault that holds items, so this one was not
    // deleted by it. Reporting it as deleted would hide the items.
    if meta.deleted && items.values().any(|item| !item.deleted) {
        return Err(CoreError::Integrity("deleted vault still holds items"));
    }

    Ok(VerifiedVault {
        row,
        entries,
        log,
        meta,
        items,
    })
}

/// One item row against its state in the verified log. Size limits are
/// checked before anything is hashed.
fn check_item(row: &ItemRow, state: &ItemState, me: &Me<'_>) -> Result<(), CoreError> {
    if row.revision != state.revision() {
        return Err(CoreError::Integrity(
            "item revision does not match the vault log",
        ));
    }
    if row.key_version != state.key_version() {
        return Err(CoreError::Integrity(
            "item key version does not match the vault log",
        ));
    }
    if row.deleted != state.is_deleted() {
        return Err(CoreError::Integrity(
            "item deletion does not match the vault log",
        ));
    }
    // Phase 1: only the local account writes. The column is informational;
    // the log entry's signature is what proves authorship.
    if row.author_id != me.id {
        return Err(CoreError::Integrity("item author is unknown"));
    }
    if row.deleted {
        if !row.sealed_item_key.is_empty() || !row.sealed_content.is_empty() {
            return Err(CoreError::Integrity("deleted item still holds content"));
        }
        return Ok(());
    }
    if row.sealed_item_key.len() != SEALED_ITEM_KEY_LEN {
        return Err(CoreError::Integrity("sealed item key has the wrong size"));
    }
    if row.sealed_content.len() > MAX_SEALED_CONTENT {
        return Err(CoreError::Integrity("item content is too large"));
    }
    let hash = item_hash(&row.sealed_item_key, &row.sealed_content);
    if !bool::from(hash.ct_eq(state.item_hash())) {
        return Err(CoreError::Integrity(
            "item content does not match the vault log",
        ));
    }
    Ok(())
}

/// The vault key at `version` of a vault that [`load_vault`] verified in this
/// transaction, which checked its grant and put the key in the cache.
pub(super) fn vault_key<'c>(
    cache: &'c KeyCache,
    vault_id: VaultId,
    version: u32,
    log: &VerifiedLog,
) -> Result<&'c VaultKey, CoreError> {
    let commitment = commitment(log, version)?;
    cache
        .0
        .get(&(vault_id, version))
        .filter(|key| bool::from(key.commitment().ct_eq(commitment)))
        .ok_or(CoreError::Integrity("vault key was not verified"))
}

/// The one commitment the log records for a key version.
fn commitment(log: &VerifiedLog, version: u32) -> Result<&[u8; 32], CoreError> {
    log.key_commitments()
        .get(&version)
        .ok_or(CoreError::Integrity(
            "vault key version is not in the vault log",
        ))
}

/// Verifies this account's grant of the vault key at `version` and makes sure
/// the key is in the cache.
///
/// The grant must be signed by a holder of Manage (Phase 1: this account,
/// through its own Manage grant), be made out to this account's X25519 key,
/// and carry the one commitment the log records for `version`. That is checked
/// every time, also when the key is cached: the cache only saves the HPKE
/// unwrap. The key itself, cached or not, must match the commitment.
fn verify_key(
    tx: &Tx<'_>,
    me: &Me<'_>,
    cache: &mut KeyCache,
    vault_id: VaultId,
    version: u32,
    log: &VerifiedLog,
) -> Result<(), CoreError> {
    let commitment = commitment(log, version)?;
    let wrap = verified_grant(tx, me, vault_id, version, commitment)?;
    if vault_key(cache, vault_id, version, log).is_ok() {
        return Ok(());
    }
    let key = VaultKey::unwrap(
        me.keys,
        &vault_id.0,
        &me.id.0,
        version,
        &wrap.wrapped,
        commitment,
    )
    .map_err(|_| CoreError::Integrity("vault key does not open"))?;
    cache.0.insert((vault_id, version), key);
    Ok(())
}

fn verified_grant(
    tx: &Tx<'_>,
    me: &Me<'_>,
    vault_id: VaultId,
    version: u32,
    commitment: &[u8; 32],
) -> Result<WrapRow, CoreError> {
    let wrap = tx
        .get_wrap(vault_id, version, me.id)?
        .ok_or(CoreError::Integrity("no vault key grant for this account"))?;
    // Phase 1: the only account that can hold Manage is this one. Level has
    // no ordering of its own, so levels are compared as bytes.
    if wrap.signer_id != me.id || wrap.level.as_u8() < Level::Manage.as_u8() {
        return Err(CoreError::Integrity(
            "vault key grant signer does not hold Manage",
        ));
    }
    if wrap.recipient_x25519 != me.public.x25519 {
        return Err(CoreError::Integrity(
            "vault key grant is made out to another key",
        ));
    }
    if !bool::from(wrap.commitment.ct_eq(commitment)) {
        return Err(CoreError::Integrity(
            "vault key grant does not match the vault log",
        ));
    }
    let grant = Grant {
        vault_id: &vault_id.0,
        version,
        member_id: &me.id.0,
        recipient: me.public,
        level: wrap.level.as_u8(),
        commitment: &wrap.commitment,
        wrapped: &wrap.wrapped,
    };
    verify_grant(me.public, &grant, &wrap.signature)
        .map_err(|_| CoreError::Integrity("vault key grant signature is invalid"))?;
    Ok(wrap)
}

/// Signs the entry that follows the verified log, checks that the extended
/// log still verifies, and stores it with the new head. Call inside the
/// transaction that verified `vault` and that writes the matching row.
pub(super) fn append(
    tx: &Tx<'_>,
    me: &Me<'_>,
    vault: &VerifiedVault,
    body: EntryBody,
) -> Result<(), CoreError> {
    append_all(tx, me, Log::Of(vault), vec![body])
}

/// The log that [`append_all`] adds to. Only a whole, verified one can be named.
pub(super) enum Log<'a> {
    /// Of a vault made in this transaction, which has no entries yet. If the
    /// store has some after all, adding the first one fails.
    New(VaultId),
    /// Of a vault verified in this transaction.
    Of(&'a VerifiedVault),
}

/// [`append`] for any number of entries, which are verified together, once.
/// Without entries to add, nothing is written.
pub(super) fn append_all(
    tx: &Tx<'_>,
    me: &Me<'_>,
    log: Log<'_>,
    bodies: Vec<EntryBody>,
) -> Result<(), CoreError> {
    if bodies.is_empty() {
        return Ok(());
    }
    let (vault_id, verified) = match log {
        Log::New(id) => (id, &[][..]),
        Log::Of(vault) => (vault.id(), &vault.entries[..]),
    };
    let mut extended = Vec::with_capacity(verified.len() + bodies.len());
    extended.extend_from_slice(verified);
    for body in bodies {
        let entry = LogEntry::new_signed(extended.last(), vault_id, body, me.id, me.keys);
        extended.push(entry);
    }
    // A write this client would refuse to read must never be stored.
    let log = verify_chain(
        &extended,
        vault_id,
        |author| (*author == me.id).then(|| me.public.clone()),
        |entry, _| entry.author == me.id,
    )?;
    for entry in &extended[verified.len()..] {
        tx.append_log(vault_id, entry.seq, &entry.to_bytes())?;
    }
    tx.put_head(vault_id, log.len(), log.head_hash())
}

#[cfg(test)]
mod tests {
    use maurus_crypto::{KdfParams, sign_grant};
    use secrecy::SecretString;

    use super::*;
    use crate::{DataDir, Session, Store};

    fn session() -> (tempfile::TempDir, Session, VaultId) {
        let tmp = tempfile::tempdir().unwrap();
        let dir = DataDir {
            root: tmp.path().join("data"),
        };
        let (mut session, _) = Session::init(
            &dir,
            &SecretString::from("pw".to_owned()),
            KdfParams::MINIMUM,
        )
        .unwrap();
        let vault = session.list_vaults().unwrap()[0].0;
        (tmp, session, vault)
    }

    /// Replaces this account's grant with a validly signed one for `key` at
    /// `level`, and empties the key cache.
    fn regrant(session: &mut Session, vault: VaultId, key: &VaultKey, level: Level) {
        let me = session.account_id;
        let commitment = key.commitment();
        let wrapped = key.wrap_for(&me.0, &session.public).unwrap();
        let signature = sign_grant(
            &session.keys,
            &Grant {
                vault_id: &vault.0,
                version: 1,
                member_id: &me.0,
                recipient: &session.public,
                level: level.as_u8(),
                commitment: &commitment,
                wrapped: &wrapped,
            },
        );
        let row = WrapRow {
            vault_id: vault,
            key_version: 1,
            member_id: me,
            recipient_x25519: session.public.x25519,
            level,
            commitment,
            wrapped,
            signer_id: me,
            signature,
        };
        session.store.tx(|tx| tx.put_wrap(&row)).unwrap();
        session.vault_keys.0.clear();
    }

    fn reason(session: &mut Session) -> &'static str {
        match session.list_vaults() {
            Err(CoreError::Integrity(reason)) => reason,
            other => panic!("expected an integrity error, got {other:?}"),
        }
    }

    /// A read that cannot store the newer head must not pass for one that has:
    /// going back to the older one would not be noticed later.
    #[test]
    fn longer_log_is_only_read_if_its_head_can_be_stored() {
        let (_tmp, mut session, vault) = session();
        let newest = session.store.read(|tx| tx.get_head(vault)).unwrap();
        let newest = newest.unwrap();
        let previous = session
            .store
            .read(|tx| Ok(tx.load_log(vault)?.swap_remove(0).1))
            .unwrap();
        let previous: [u8; 32] = Sha256::digest(&previous).into();
        assert_eq!(newest.len, 2);
        session
            .store
            .tx(|tx| tx.put_head(vault, 1, &previous))
            .unwrap();

        let path = session.dir.db_path();
        let closed = std::mem::replace(&mut session.store, Store::in_memory());
        closed.close().unwrap();
        session.store = Store::open_as_if_read_only(&path);
        assert_eq!(session.list_vaults(), Err(CoreError::ReadOnly));

        session.store = Store::open(&path).unwrap();
        session.list_vaults().unwrap();
        let stored = session.store.read(|tx| tx.get_head(vault)).unwrap();
        assert_eq!(stored, Some(newest));
    }

    #[test]
    fn validly_signed_grant_for_another_key_is_refused() {
        // A Manage holder handing out a different key for the same version:
        // the log's single commitment refuses it.
        let (_tmp, mut session, vault) = session();
        let other = VaultKey::generate(vault.0, 1);
        regrant(&mut session, vault, &other, Level::Manage);
        assert_eq!(
            reason(&mut session),
            "vault key grant does not match the vault log"
        );
    }

    #[test]
    fn validly_signed_grant_below_manage_is_refused() {
        let (_tmp, mut session, vault) = session();
        // The right key, so only the level is wrong.
        let key = {
            let (store, cache, me) = session.parts();
            store
                .tx(|tx| {
                    let verified = load_vault(tx, &me, cache, vault)?;
                    let key = vault_key(cache, vault, 1, &verified.log)?;
                    // Rebuilt through a wrap, since a key cannot be cloned.
                    let wrapped = key.wrap_for(&me.id.0, me.public)?;
                    Ok(VaultKey::unwrap(
                        me.keys,
                        &vault.0,
                        &me.id.0,
                        1,
                        &wrapped,
                        &key.commitment(),
                    )?)
                })
                .unwrap()
        };
        for level in [Level::Read, Level::Write] {
            regrant(&mut session, vault, &key, level);
            assert_eq!(
                reason(&mut session),
                "vault key grant signer does not hold Manage"
            );
        }
        regrant(&mut session, vault, &key, Level::Manage);
        session.list_vaults().unwrap();
    }

    #[test]
    fn cached_key_is_rechecked_against_the_log() {
        let (_tmp, mut session, vault) = session();
        session.list_vaults().unwrap();
        // A cached key that no longer matches the log's commitment is not
        // used: the grant is checked again.
        session
            .vault_keys
            .0
            .insert((vault, 1), VaultKey::generate(vault.0, 1));
        session.list_vaults().unwrap();
        let me = session.account_id;
        let commitment = session
            .store
            .tx(|tx| Ok(tx.get_wrap(vault, 1, me)?.unwrap().commitment))
            .unwrap();
        assert_eq!(session.vault_keys.0[&(vault, 1)].commitment(), commitment);
    }
}
