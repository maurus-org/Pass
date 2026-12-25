//! The local SQLite database: typed rows of ciphertext, public keys, hashes
//! and ids.
//!
//! The store does no cryptography and verifies no signature. Everything read
//! from it is untrusted until the caller has checked it.
//!
//! Changes go through [`Store::tx`], which takes the write lock when it begins.
//! So what one transaction reads cannot change before it commits, and two
//! processes cannot both append the same log entry. [`Store::read`] sees one
//! state of the database, whatever others write meanwhile, and takes no lock
//! that would keep them from it.
//!
//! Reading works without free space, and in a directory that cannot be written;
//! see [`Store::open`]. What is checked stays the same.

use std::fs::{self, File, OpenOptions, Permissions};
use std::io::ErrorKind;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use maurus_crypto::KdfParams;
use rusqlite::config::DbConfig;
use rusqlite::{
    Connection, ErrorCode, MAIN_DB, OpenFlags, OptionalExtension, Params, Row, Transaction,
    TransactionBehavior, ffi, params,
};
use rustix::fs::{Access, access};
use rustix::io::Errno;

use crate::datadir::check_private_file;
use crate::{AccountId, CoreError, Id, ItemId, Level, VaultId};

const MIGRATION: &str = include_str!("migrations/0001_init.sql");
/// The `meta.schema_version` this build reads and writes.
const SCHEMA_VERSION: [u8; 4] = 2u32.to_be_bytes();
/// "MPS1", as set by the migration.
const APPLICATION_ID: i64 = 0x4D50_5331;
const ABORTED: CoreError = CoreError::Integrity("transaction aborted");
const ALL_ITEMS: &str = "SELECT id, vault_id, revision, key_version, sealed_item_key,
        sealed_content, author_id, deleted
    FROM items ORDER BY id, vault_id";
const VAULT_ITEMS: &str = "SELECT id, vault_id, revision, key_version, sealed_item_key,
        sealed_content, author_id, deleted
    FROM items WHERE vault_id = ?1 ORDER BY id";
const VAULTS_WITH_ITEM: &str = "SELECT vault_id FROM items WHERE id = ?1 ORDER BY vault_id";
const BUSY_TIMEOUT: Duration = Duration::from_millis(5000);

const NOT_A_VAULT: CoreError =
    CoreError::Integrity("database is corrupt or not a Maurus Pass vault");
const MALFORMED: CoreError = CoreError::Integrity("database holds a malformed value");

/// The local account. There is at most one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountRow {
    /// The account.
    pub id: AccountId,
    /// Argon2id cost. Returned as stored: not validated here.
    pub kdf: KdfParams,
    /// Argon2id salt.
    pub salt: [u8; 16],
    /// The sealed private keys.
    pub sealed_keys: Vec<u8>,
    /// X25519 public key.
    pub x25519_pub: [u8; 32],
    /// Ed25519 public key.
    pub ed25519_pub: [u8; 32],
}

/// A vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultRow {
    /// The vault.
    pub id: VaultId,
    /// Sealed name and description.
    pub sealed_meta: Vec<u8>,
    /// The latest vault key version.
    pub current_key_version: u32,
    /// Whether the vault is deleted.
    pub deleted: bool,
}

/// One vault key version, wrapped to one member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrapRow {
    /// The vault.
    pub vault_id: VaultId,
    /// The vault key version.
    pub key_version: u32,
    /// The member who can unwrap it.
    pub member_id: AccountId,
    /// The member's X25519 public key at the time of the grant.
    pub recipient_x25519: [u8; 32],
    /// The access granted.
    pub level: Level,
    /// The vault key's public commitment.
    pub commitment: [u8; 32],
    /// The HPKE-wrapped vault key.
    pub wrapped: Vec<u8>,
    /// The account that signed the grant.
    pub signer_id: AccountId,
    /// The grant signature.
    pub signature: [u8; 64],
}

/// The latest revision of an item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemRow {
    /// The item. Unique only in its vault.
    pub id: ItemId,
    /// The vault that holds it.
    pub vault_id: VaultId,
    /// From 1.
    pub revision: u64,
    /// The vault key version that seals the item key.
    pub key_version: u32,
    /// The item key, sealed with the vault key.
    pub sealed_item_key: Vec<u8>,
    /// The content, sealed with the item key.
    pub sealed_content: Vec<u8>,
    /// Who wrote this revision.
    pub author_id: AccountId,
    /// Whether the item is deleted.
    pub deleted: bool,
}

/// The newest log head seen for a vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeadRow {
    /// Number of entries in the log.
    pub len: u64,
    /// Hash of the last one.
    pub head: [u8; 32],
}

/// An open database.
#[derive(Debug)]
pub struct Store {
    conn: Connection,
    /// Of a database opened as [`Mode::Unchanging`]: the file, and what it was
    /// like before.
    unchanging: Option<(PathBuf, Stamp)>,
}

/// How a database is opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Together with other programs. They share an index of the write-ahead log,
    /// in the file `-shm`, which takes 32 KiB on the disk.
    Shared,
    /// Alone: the index is in memory, and any other program finds the database
    /// busy. For a full disk.
    Alone,
    /// As a file that nobody changes, without a lock, a write-ahead log or any
    /// file next to it. For a directory in which none can be made.
    Unchanging,
}

/// Which file it is, and when and how it was last changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stamp {
    file: (u64, u64),
    len: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

/// A file next to the database, without which it may not be complete.
#[derive(Debug, PartialEq, Eq)]
enum SideFile {
    /// The write-ahead log.
    Log(PathBuf),
    /// The index of one.
    Index(PathBuf),
}

impl Stamp {
    fn of(meta: &fs::Metadata) -> Self {
        Self {
            file: (meta.dev(), meta.ino()),
            len: meta.len(),
            modified: (meta.mtime(), meta.mtime_nsec()),
            changed: (meta.ctime(), meta.ctime_nsec()),
        }
    }
}

impl Store {
    /// Creates a new database at `path` with mode 0600. The directory must
    /// exist.
    ///
    /// # Errors
    /// [`CoreError::Io`] if `path`, or a journal file left over next to it,
    /// already exists, or if the file cannot be created. A failed call leaves
    /// no file behind.
    pub fn create(path: &Path) -> Result<Store, CoreError> {
        for existing in
            std::iter::once(path.to_owned()).chain(side_files(path, &["-wal", "-shm", "-journal"]))
        {
            if fs::symlink_metadata(&existing).is_ok() {
                return Err(CoreError::Io(format!(
                    "{} already exists",
                    existing.display()
                )));
            }
        }
        // The file is made private before SQLite sees it. `create_new` fails
        // on anything already there, a dangling symlink included.
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|error| io_error(&error, path))?;

        // Closed before SQLite opens the file: closing a descriptor later
        // would drop SQLite's locks.
        let created = make_private(file, path).and_then(|()| {
            let mut conn = connect(path, Mode::Shared, OpenFlags::SQLITE_OPEN_CREATE)?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_error)?;
            tx.execute_batch(MIGRATION).map_err(db_error)?;
            tx.commit().map_err(db_error)?;
            write_ahead(&conn, path)?;
            Ok(Store {
                conn,
                unchanging: None,
            })
        });
        if created.is_err() {
            // Best effort; the first error is the one to report.
            let _ = fs::remove_file(path);
            for file in side_files(path, &["-wal", "-shm", "-journal"]) {
                let _ = fs::remove_file(file);
            }
        }
        created
    }

    /// Opens an existing database. It is never created, and a file that is
    /// rejected is not written to.
    ///
    /// The file is untrusted. Before anything of it is queried, its
    /// application id must be ours and its schema exactly the one this build
    /// creates, so that no virtual table, view or expression from the file is
    /// ever run.
    ///
    /// Check the data directory first ([`crate::DataDir::check_permissions`])
    /// and pass the path it gives: this does not look at the directories.
    ///
    /// On a full disk the database is opened for this program alone, which needs
    /// no space. If the directory cannot be written and there is no write-ahead
    /// log, so that `path` alone holds everything, it is opened as a file that
    /// nobody changes ([`Store::is_writable`]). The same checks are made in each
    /// case.
    ///
    /// # Errors
    /// [`CoreError::NotFound`] if there is no file, [`CoreError::Integrity`]
    /// if it is corrupt or not a Maurus Pass database;
    /// [`CoreError::UnsupportedVersion`] if it is one of another schema
    /// version; [`CoreError::Io`] if it is not a private regular file with one
    /// name, a rollback journal lies next to it, or it cannot be read;
    /// [`CoreError::Busy`].
    pub fn open(path: &Path) -> Result<Store, CoreError> {
        let meta = fs::symlink_metadata(path).map_err(|error| match error.kind() {
            ErrorKind::NotFound => CoreError::NotFound,
            _ => io_error(&error, path),
        })?;
        check_private_file(path, &meta, rustix::process::geteuid().as_raw())?;
        let stamp = Stamp::of(&meta);
        // The database is always in WAL mode once it is complete, so a journal
        // is left from a failed creation or was planted. SQLite would replay
        // it into the file before any check.
        for journal in side_files(path, &["-journal"]) {
            if fs::symlink_metadata(&journal).is_ok() {
                return Err(CoreError::Io(format!(
                    "unexpected journal {}: move it away",
                    journal.display()
                )));
            }
        }
        let read_only = cannot_write_beside(path);
        let side_file = if read_only {
            needed_side_file(path)?
        } else {
            None
        };
        if read_only && side_file.is_none() {
            return Store::open_unchanging(path, stamp);
        }
        let conn = match Store::open_as(path, Mode::Shared) {
            Err(CoreError::DiskFull) => Store::open_as(path, Mode::Alone)?,
            Err(CoreError::Io(_) | CoreError::ReadOnly) if let Some(file) = side_file => {
                return Err(CoreError::Io(why_not_read(&file)));
            }
            conn => conn?,
        };
        Ok(Store {
            conn,
            unchanging: None,
        })
    }

    /// `stamp` is what the file was like before anything was looked at.
    fn open_unchanging(path: &Path, stamp: Stamp) -> Result<Store, CoreError> {
        let opened = Store::open_as(path, Mode::Unchanging);
        unchanged(path, stamp)?;
        Ok(Store {
            conn: opened?,
            unchanging: Some((path.to_owned(), stamp)),
        })
    }

    /// Something to put in the place of a store that is to be closed.
    #[cfg(test)]
    pub(crate) fn in_memory() -> Store {
        Store {
            conn: Connection::open_in_memory().unwrap(),
            unchanging: None,
        }
    }

    /// Opens a closed database as if its directory could not be written.
    #[cfg(test)]
    pub(crate) fn open_as_if_read_only(path: &Path) -> Store {
        assert_eq!(needed_side_file(path), Ok(None));
        let stamp = Stamp::of(&fs::symlink_metadata(path).unwrap());
        Store::open_unchanging(path, stamp).unwrap()
    }

    /// Whether changes can be made, as far as can be told without trying.
    #[must_use]
    pub fn is_writable(&self) -> bool {
        self.unchanging.is_none() && self.conn.is_readonly(MAIN_DB) == Ok(false)
    }

    /// Opens the database and checks it, as [`Store::open`] describes.
    fn open_as(path: &Path, mode: Mode) -> Result<Connection, CoreError> {
        let conn = connect(path, mode, OpenFlags::empty())?;
        // Only reads until the file has passed every check, and closing a
        // rejected file must not fold its WAL into it either.
        let checkpoint_on_close = |on: bool| {
            conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, !on)
                .map_err(db_error)
        };
        checkpoint_on_close(false)?;

        let application_id: i64 = conn
            .pragma_query_value(None, "application_id", |row| row.get(0))
            .map_err(db_error)?;
        if application_id != APPLICATION_ID {
            return Err(NOT_A_VAULT);
        }
        let (found, expected) = (schema(&conn)?, expected_schema()?);
        if found != expected {
            // Another version may well have other tables. Only a `meta` that is
            // exactly ours, and so a plain table, is asked for the version.
            let meta = |rows: &[SchemaRow]| -> Vec<SchemaRow> {
                let about_meta = |row: &&SchemaRow| row.1 == "meta" || row.2 == "meta";
                rows.iter().filter(about_meta).cloned().collect()
            };
            if meta(&found) == meta(&expected)
                && schema_version(&conn).is_ok_and(|version| version != SCHEMA_VERSION)
            {
                return Err(CoreError::UnsupportedVersion);
            }
            return Err(NOT_A_VAULT);
        }
        // Finds truncation and damaged pages now, not halfway through a write.
        let check: String = conn
            .query_row("PRAGMA quick_check(1)", [], |row| row.get(0))
            .map_err(db_error)?;
        if check != "ok" {
            return Err(NOT_A_VAULT);
        }
        if schema_version(&conn)? != SCHEMA_VERSION {
            return Err(CoreError::UnsupportedVersion);
        }
        if mode != Mode::Unchanging {
            checkpoint_on_close(true)?;
            write_ahead(&conn, path)?;
        }
        Ok(conn)
    }

    /// Runs `f` in one transaction, holding the write lock from the start.
    /// Commits if `f` returns `Ok`, else rolls back. Pass every error from
    /// [`Tx`] on with `?`.
    ///
    /// # Errors
    /// What `f` returns; [`CoreError::Busy`] if the lock stays taken for five
    /// seconds; [`CoreError::DiskFull`]; [`CoreError::ReadOnly`];
    /// [`CoreError::Integrity`] if SQLite rolled the transaction back on its
    /// own and `f` carried on. Nothing was changed then. Only after
    /// [`CoreError::OutcomeUnknown`], from the commit, something may have been.
    pub fn tx<T>(
        &mut self,
        f: impl FnOnce(&Tx<'_>) -> Result<T, CoreError>,
    ) -> Result<T, CoreError> {
        self.run(TransactionBehavior::Immediate, f)
    }

    /// Runs `f` in one transaction for reading: everything in it is of the same
    /// state. Others can write meanwhile. `f` may write too, but that fails with
    /// [`CoreError::Busy`] if another did since `f` began.
    ///
    /// # Errors
    /// As [`Store::tx`]; [`CoreError::Busy`] too if the database was changed
    /// although its directory could not be written.
    pub fn read<T>(
        &mut self,
        f: impl FnOnce(&Tx<'_>) -> Result<T, CoreError>,
    ) -> Result<T, CoreError> {
        let result = self.run(TransactionBehavior::Deferred, f);
        // Also after an error, which can come from having read two states.
        if let Some((path, stamp)) = &self.unchanging {
            unchanged(path, *stamp)?;
        }
        result
    }

    fn run<T>(
        &mut self,
        behavior: TransactionBehavior,
        f: impl FnOnce(&Tx<'_>) -> Result<T, CoreError>,
    ) -> Result<T, CoreError> {
        #[cfg(test)]
        TRANSACTIONS.set(TRANSACTIONS.get() + 1);
        let tx = Tx(self
            .conn
            .transaction_with_behavior(behavior)
            .map_err(db_error)?);
        // Dropping the transaction on an early return rolls it back.
        let value = f(&tx)?;
        tx.live()?;
        tx.0.commit().map_err(commit_error)?;
        Ok(value)
    }

    /// Lets the database grow by `more` pages of 4 KiB, after which it is full.
    #[cfg(test)]
    pub(crate) fn limit_pages(&self, more: i64) {
        let pages: i64 = self
            .conn
            .query_row("PRAGMA page_count", [], |row| row.get(0))
            .unwrap();
        self.conn
            .pragma_update_and_check(None, "max_page_count", pages + more, |_| Ok(()))
            .unwrap();
    }

    /// Copies everything in the write-ahead log into the database file and
    /// truncates the log to zero bytes, so old pages (such as superseded
    /// sealed keys) do not linger in it.
    ///
    /// # Errors
    /// [`CoreError::Busy`] if another connection kept the checkpoint from
    /// completing; [`CoreError::Io`] if it fails.
    pub fn checkpoint(&mut self) -> Result<(), CoreError> {
        let busy: i64 = self
            .conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))
            .map_err(db_error)?;
        if busy != 0 {
            return Err(CoreError::Busy);
        }
        Ok(())
    }

    /// Checkpoints ([`Store::checkpoint`]) and closes the database. With no
    /// other connection open, SQLite then removes the write-ahead log, so the
    /// database file alone holds every committed change.
    ///
    /// # Errors
    /// As [`Store::checkpoint`], or [`CoreError::Io`] if closing fails.
    pub fn close(mut self) -> Result<(), CoreError> {
        self.checkpoint()?;
        self.conn.close().map_err(|(_, error)| db_error(error))
    }
}

/// The rows of the database, inside a transaction of [`Store::tx`] or
/// [`Store::read`].
///
/// `get_*` returns `None` for a missing row. `list_*` includes deleted rows.
/// `put_*` inserts a row or replaces the one with the same key.
///
/// Every method fails with [`CoreError::Integrity`] if a stored value is
/// malformed or a constraint would be broken, [`CoreError::InvalidInput`] if
/// an integer does not fit the database, and [`CoreError::Io`] or
/// [`CoreError::Busy`] if the database cannot be used.
pub struct Tx<'conn>(Transaction<'conn>);

impl Tx<'_> {
    /// Stores the account.
    ///
    /// # Errors
    /// [`CoreError::Integrity`] if another account is stored.
    pub fn put_account(&self, row: &AccountRow) -> Result<(), CoreError> {
        if self.get_account()?.is_some_and(|old| old.id != row.id) {
            return Err(CoreError::Integrity(
                "database already holds another account",
            ));
        }
        self.execute(
            "INSERT INTO account
                 (id, kdf_m, kdf_t, kdf_p, salt, sealed_keys, x25519_pub, ed25519_pub)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT (id) DO UPDATE SET
                 kdf_m = excluded.kdf_m, kdf_t = excluded.kdf_t, kdf_p = excluded.kdf_p,
                 salt = excluded.salt, sealed_keys = excluded.sealed_keys,
                 x25519_pub = excluded.x25519_pub, ed25519_pub = excluded.ed25519_pub",
            params![
                row.id.0,
                row.kdf.m_kib,
                row.kdf.t,
                row.kdf.p,
                row.salt,
                row.sealed_keys,
                row.x25519_pub,
                row.ed25519_pub,
            ],
        )?;
        Ok(())
    }

    /// The account.
    ///
    /// # Errors
    /// [`CoreError::Integrity`] if there is more than one.
    pub fn get_account(&self) -> Result<Option<AccountRow>, CoreError> {
        let mut rows = self.list(
            "SELECT id, kdf_m, kdf_t, kdf_p, salt, sealed_keys, x25519_pub, ed25519_pub
             FROM account LIMIT 2",
            [],
            |row| {
                Ok(AccountRow {
                    id: id(row, 0)?,
                    kdf: KdfParams {
                        m_kib: row.get(1)?,
                        t: row.get(2)?,
                        p: row.get(3)?,
                    },
                    salt: row.get(4)?,
                    sealed_keys: row.get(5)?,
                    x25519_pub: row.get(6)?,
                    ed25519_pub: row.get(7)?,
                })
            },
        )?;
        if rows.len() > 1 {
            return Err(CoreError::Integrity("database holds more than one account"));
        }
        Ok(rows.pop())
    }

    /// Stores a vault.
    pub fn put_vault(&self, row: &VaultRow) -> Result<(), CoreError> {
        self.execute(
            "INSERT INTO vaults (id, sealed_meta, current_key_version, deleted)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (id) DO UPDATE SET
                 sealed_meta = excluded.sealed_meta,
                 current_key_version = excluded.current_key_version,
                 deleted = excluded.deleted",
            params![
                row.id.0,
                row.sealed_meta,
                row.current_key_version,
                row.deleted
            ],
        )?;
        Ok(())
    }

    /// One vault, deleted or not.
    pub fn get_vault(&self, vault: VaultId) -> Result<Option<VaultRow>, CoreError> {
        self.get(
            "SELECT id, sealed_meta, current_key_version, deleted FROM vaults WHERE id = ?1",
            params![vault.0],
            vault_row,
        )
    }

    /// All vaults, ordered by id.
    pub fn list_vaults(&self) -> Result<Vec<VaultRow>, CoreError> {
        self.list(
            "SELECT id, sealed_meta, current_key_version, deleted FROM vaults ORDER BY id",
            [],
            vault_row,
        )
    }

    /// Whether the log, heads, key wraps or items mention a vault that has no
    /// row in `vaults`. Deleting a vault keeps its row, so that never happens
    /// in an intact database.
    pub fn has_rows_without_vault(&self) -> Result<bool, CoreError> {
        let found: Option<bool> = self.get(
            "SELECT EXISTS (
                 SELECT vault_id FROM vault_log
                 UNION SELECT vault_id FROM vault_heads
                 UNION SELECT vault_id FROM vault_key_wraps
                 UNION SELECT vault_id FROM items
                 EXCEPT SELECT id FROM vaults)",
            [],
            |row| row.get(0),
        )?;
        Ok(found.unwrap_or(false))
    }

    /// Marks a vault deleted. Nothing is removed, and its items are not touched.
    ///
    /// # Errors
    /// [`CoreError::NotFound`] if there is no such vault.
    pub fn delete_vault(&self, vault: VaultId) -> Result<(), CoreError> {
        let changed = self.execute(
            "UPDATE vaults SET deleted = 1 WHERE id = ?1",
            params![vault.0],
        )?;
        if changed == 0 {
            return Err(CoreError::NotFound);
        }
        Ok(())
    }

    /// Stores a wrapped vault key. The vault must be stored already.
    pub fn put_wrap(&self, row: &WrapRow) -> Result<(), CoreError> {
        self.execute(
            "INSERT INTO vault_key_wraps
                 (vault_id, key_version, member_id, recipient_x25519, level,
                  commitment, wrapped, signer_id, signature)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT (vault_id, key_version, member_id) DO UPDATE SET
                 recipient_x25519 = excluded.recipient_x25519, level = excluded.level,
                 commitment = excluded.commitment, wrapped = excluded.wrapped,
                 signer_id = excluded.signer_id, signature = excluded.signature",
            params![
                row.vault_id.0,
                row.key_version,
                row.member_id.0,
                row.recipient_x25519,
                row.level.as_u8(),
                row.commitment,
                row.wrapped,
                row.signer_id.0,
                row.signature,
            ],
        )?;
        Ok(())
    }

    /// One member's wrap of one key version.
    pub fn get_wrap(
        &self,
        vault: VaultId,
        key_version: u32,
        member: AccountId,
    ) -> Result<Option<WrapRow>, CoreError> {
        self.get(
            "SELECT vault_id, key_version, member_id, recipient_x25519, level,
                    commitment, wrapped, signer_id, signature
             FROM vault_key_wraps
             WHERE vault_id = ?1 AND key_version = ?2 AND member_id = ?3",
            params![vault.0, key_version, member.0],
            wrap_row,
        )
    }

    /// Every wrap of a vault, ordered by key version then member.
    pub fn list_wraps(&self, vault: VaultId) -> Result<Vec<WrapRow>, CoreError> {
        self.list(
            "SELECT vault_id, key_version, member_id, recipient_x25519, level,
                    commitment, wrapped, signer_id, signature
             FROM vault_key_wraps WHERE vault_id = ?1 ORDER BY key_version, member_id",
            params![vault.0],
            wrap_row,
        )
    }

    /// Stores an item. Its vault must be stored already. An item with the same id
    /// in another vault is another item, and stays as it is.
    pub fn put_item(&self, row: &ItemRow) -> Result<(), CoreError> {
        self.execute(
            "INSERT INTO items
                 (id, vault_id, revision, key_version, sealed_item_key, sealed_content,
                  author_id, deleted)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT (vault_id, id) DO UPDATE SET
                 revision = excluded.revision,
                 key_version = excluded.key_version,
                 sealed_item_key = excluded.sealed_item_key,
                 sealed_content = excluded.sealed_content, author_id = excluded.author_id,
                 deleted = excluded.deleted",
            params![
                row.id.0,
                row.vault_id.0,
                to_int(row.revision)?,
                row.key_version,
                row.sealed_item_key,
                row.sealed_content,
                row.author_id.0,
                row.deleted,
            ],
        )?;
        Ok(())
    }

    /// The vaults that have an item with this id, deleted or not, ordered by id.
    pub fn vaults_with_item(&self, item: ItemId) -> Result<Vec<VaultId>, CoreError> {
        self.list(VAULTS_WITH_ITEM, params![item.0], |row| id(row, 0))
    }

    /// The items of `vault`, or of every vault, ordered by id and then
    /// by vault.
    pub fn list_items(&self, vault: Option<VaultId>) -> Result<Vec<ItemRow>, CoreError> {
        match vault {
            Some(vault) => self.list(VAULT_ITEMS, params![vault.0], item_row),
            None => self.list(ALL_ITEMS, [], item_row),
        }
    }

    /// Adds the log entry at `seq`. Entries are never replaced.
    ///
    /// # Errors
    /// [`CoreError::Integrity`] if the vault has an entry at `seq`.
    pub fn append_log(&self, vault: VaultId, seq: u64, entry: &[u8]) -> Result<(), CoreError> {
        self.execute(
            "INSERT INTO vault_log (vault_id, seq, entry) VALUES (?1, ?2, ?3)",
            params![vault.0, to_int(seq)?, entry],
        )?;
        Ok(())
    }

    /// The log entries of a vault, each after the `seq` it is stored under, which
    /// orders them. That each has its own is for the caller to check: the next
    /// entry is stored in relation to it.
    pub fn load_log(&self, vault: VaultId) -> Result<Vec<(u64, Vec<u8>)>, CoreError> {
        self.list(
            "SELECT seq, entry FROM vault_log WHERE vault_id = ?1 ORDER BY seq",
            params![vault.0],
            |row| Ok((unsigned(row, 0)?, row.get(1)?)),
        )
    }

    /// The stored log head of a vault.
    pub fn get_head(&self, vault: VaultId) -> Result<Option<HeadRow>, CoreError> {
        self.get(
            "SELECT len, head FROM vault_heads WHERE vault_id = ?1",
            params![vault.0],
            |row| {
                Ok(HeadRow {
                    len: unsigned(row, 0)?,
                    head: row.get(1)?,
                })
            },
        )
    }

    /// Stores the log head of a vault. Whether it extends the old one is for
    /// the caller to check.
    pub fn put_head(&self, vault: VaultId, len: u64, head: &[u8; 32]) -> Result<(), CoreError> {
        self.execute(
            "INSERT INTO vault_heads (vault_id, len, head) VALUES (?1, ?2, ?3)
             ON CONFLICT (vault_id) DO UPDATE SET len = excluded.len, head = excluded.head",
            params![vault.0, to_int(len)?, head],
        )?;
        Ok(())
    }

    /// Fails if SQLite has rolled the transaction back, as it may after some
    /// errors. A statement run then would commit on its own.
    fn live(&self) -> Result<(), CoreError> {
        if self.0.is_autocommit() {
            Err(ABORTED)
        } else {
            Ok(())
        }
    }

    /// Runs one statement and returns the number of rows changed. `sql` is
    /// always a constant: values go in as parameters.
    fn execute(&self, sql: &'static str, params: impl Params) -> Result<usize, CoreError> {
        self.live()?;
        self.0.execute(sql, params).map_err(db_error)
    }

    fn get<T>(
        &self,
        sql: &'static str,
        params: impl Params,
        read: impl FnOnce(&Row<'_>) -> rusqlite::Result<T>,
    ) -> Result<Option<T>, CoreError> {
        self.live()?;
        self.0
            .query_row(sql, params, read)
            .optional()
            .map_err(db_error)
    }

    fn list<T>(
        &self,
        sql: &'static str,
        params: impl Params,
        read: impl FnMut(&Row<'_>) -> rusqlite::Result<T>,
    ) -> Result<Vec<T>, CoreError> {
        self.live()?;
        let mut statement = self.0.prepare(sql).map_err(db_error)?;
        let rows = statement.query_map(params, read).map_err(db_error)?;
        rows.collect::<rusqlite::Result<_>>().map_err(db_error)
    }
}

fn id(row: &Row<'_>, column: usize) -> rusqlite::Result<Id> {
    row.get(column).map(Id)
}

fn unsigned(row: &Row<'_>, column: usize) -> rusqlite::Result<u64> {
    let value: i64 = row.get(column)?;
    u64::try_from(value).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(column, value))
}

fn vault_row(row: &Row<'_>) -> rusqlite::Result<VaultRow> {
    Ok(VaultRow {
        id: id(row, 0)?,
        sealed_meta: row.get(1)?,
        current_key_version: row.get(2)?,
        deleted: row.get(3)?,
    })
}

fn wrap_row(row: &Row<'_>) -> rusqlite::Result<WrapRow> {
    let level: u8 = row.get(4)?;
    Ok(WrapRow {
        vault_id: id(row, 0)?,
        key_version: row.get(1)?,
        member_id: id(row, 2)?,
        recipient_x25519: row.get(3)?,
        level: Level::from_u8(level)
            .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(4, level.into()))?,
        commitment: row.get(5)?,
        wrapped: row.get(6)?,
        signer_id: id(row, 7)?,
        signature: row.get(8)?,
    })
}

fn item_row(row: &Row<'_>) -> rusqlite::Result<ItemRow> {
    Ok(ItemRow {
        id: id(row, 0)?,
        vault_id: id(row, 1)?,
        revision: unsigned(row, 2)?,
        key_version: row.get(3)?,
        sealed_item_key: row.get(4)?,
        sealed_content: row.get(5)?,
        author_id: id(row, 6)?,
        deleted: row.get(7)?,
    })
}

fn to_int(value: u64) -> Result<i64, CoreError> {
    i64::try_from(value).map_err(|_| CoreError::InvalidInput("number out of range"))
}

/// Whether no file can be made in the directory of `path`.
fn cannot_write_beside(path: &Path) -> bool {
    // For the real user, who is also the effective one: mpass is not setuid.
    path.parent().is_some_and(|dir| {
        matches!(
            access(dir, Access::WRITE_OK | Access::EXEC_OK),
            Err(Errno::ACCESS | Errno::PERM | Errno::ROFS)
        )
    })
}

/// The file that says that there may be more to the database than the file at
/// `path`: a write-ahead log with something in it, or else an index of one, which
/// means that another program has it open or was killed.
fn needed_side_file(path: &Path) -> Result<Option<SideFile>, CoreError> {
    for (file, is_log) in side_files(path, &["-wal", "-shm"]).zip([true, false]) {
        match fs::symlink_metadata(&file) {
            Ok(meta) if is_log && meta.is_file() && meta.len() == 0 => {}
            Ok(_) if is_log => return Ok(Some(SideFile::Log(file))),
            Ok(_) => return Ok(Some(SideFile::Index(file))),
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(io_error(&error, &file)),
        }
    }
    Ok(None)
}

/// Why a database next to `file` was not read in a directory that cannot be
/// written. Without the log, an older state would pass for the present one.
fn why_not_read(file: &SideFile) -> String {
    let (file, why) = match file {
        SideFile::Log(file) => (
            file,
            "can hold changes that are not in the database yet, and reading them takes",
        ),
        SideFile::Index(file) => (
            file,
            "is there, so another program has the vault open or was killed, and reading it then \
             takes",
        ),
    };
    format!(
        "{} {why} a data directory that can be written: copy the whole directory to a disk where \
         it can be",
        file.display()
    )
}

/// Fails if the file at `path` is not as it was at `stamp`: what was read since
/// may be of several states, which would look like damage.
fn unchanged(path: &Path, stamp: Stamp) -> Result<(), CoreError> {
    let meta = fs::symlink_metadata(path).map_err(|error| io_error(&error, path))?;
    if Stamp::of(&meta) == stamp {
        Ok(())
    } else {
        Err(CoreError::Busy)
    }
}

/// `path`, which is absolute, as a URI that tells SQLite never to lock it or to
/// look for files next to it.
fn unchanging_uri(path: &Path) -> String {
    let mut uri = String::from("file:");
    for &byte in path.as_os_str().as_bytes() {
        if byte.is_ascii_alphanumeric() || b"/-._~".contains(&byte) {
            uri.push(char::from(byte));
        } else {
            uri.push_str(&format!("%{byte:02X}"));
        }
    }
    uri.push_str("?immutable=1");
    uri
}

/// Switches to the write-ahead log. SQLite gives its files the mode of the
/// database file, so they are private without a `chmod` by path.
fn write_ahead(conn: &Connection, path: &Path) -> Result<(), CoreError> {
    let mode: String = conn
        .pragma_update_and_check(None, "journal_mode", "wal", |row| row.get(0))
        .map_err(db_error)?;
    if mode != "wal" {
        return Err(CoreError::Io(format!(
            "cannot use a write-ahead log for {}",
            path.display()
        )));
    }
    Ok(())
}

/// Opens a connection to an existing file and hardens it. Writes nothing.
fn connect(path: &Path, mode: Mode, extra: OpenFlags) -> Result<Connection, CoreError> {
    // The bundled SQLite is built to read `file:` names as URIs whatever the
    // flags say. An absolute path never starts that way. Resolving the parent
    // also lets NOFOLLOW reject a symlinked database without rejecting a
    // symlink higher up the path.
    let name = path
        .file_name()
        .ok_or_else(|| CoreError::Io(format!("{} does not name a file", path.display())))?;
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let path = fs::canonicalize(parent)
        .map_err(|error| io_error(&error, parent))?
        .join(name);

    let flags = OpenFlags::SQLITE_OPEN_NO_MUTEX | OpenFlags::SQLITE_OPEN_NOFOLLOW | extra;
    let conn = if mode == Mode::Unchanging {
        let flags = flags | OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI;
        Connection::open_with_flags(unchanging_uri(&path), flags)
    } else {
        Connection::open_with_flags(path, flags | OpenFlags::SQLITE_OPEN_READ_WRITE)
    }
    .map_err(db_error)?;
    if mode == Mode::Alone {
        // First of all: some of the other settings already read the file.
        conn.pragma_update_and_check(None, "locking_mode", "exclusive", |_| Ok(()))
            .map_err(db_error)?;
    }
    harden(&conn)?;
    Ok(conn)
}

/// The settings of every connection. Writes nothing.
fn harden(conn: &Connection) -> Result<(), CoreError> {
    conn.busy_timeout(BUSY_TIMEOUT).map_err(db_error)?;
    // The schema has no triggers or views, so none in the file may run.
    for (option, on) in [
        (DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true),
        (DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, false),
        (DbConfig::SQLITE_DBCONFIG_ENABLE_VIEW, false),
    ] {
        conn.set_db_config(option, on).map_err(db_error)?;
    }
    for (pragma, value) in [
        ("trusted_schema", "OFF"),
        ("cell_size_check", "ON"),
        ("foreign_keys", "ON"),
        ("secure_delete", "ON"),
        ("synchronous", "FULL"),
        // Truncates the WAL when it is reset, so old rows do not sit in it.
        ("journal_size_limit", "0"),
    ] {
        conn.pragma_update(None, pragma, value).map_err(db_error)?;
    }
    Ok(())
}

/// One row of `sqlite_schema`: type, name, table and SQL.
type SchemaRow = (String, String, String, Option<String>);

/// The stored schema version. Check that `meta` is our table first.
fn schema_version(conn: &Connection) -> Result<Vec<u8>, CoreError> {
    conn.query_row(
        "SELECT value FROM meta WHERE key = 'schema_version'",
        [],
        |row| row.get(0),
    )
    .map_err(|error| match error {
        rusqlite::Error::QueryReturnedNoRows => NOT_A_VAULT,
        error => db_error(error),
    })
}

/// The schema of the database. Reading it parses the `CREATE` statements but
/// runs nothing in them.
fn schema(conn: &Connection) -> Result<Vec<SchemaRow>, CoreError> {
    let mut statement = conn
        .prepare("SELECT type, name, tbl_name, sql FROM sqlite_schema ORDER BY name, type")
        .map_err(db_error)?;
    let rows = statement
        .query_map([], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })
        .map_err(db_error)?;
    rows.collect::<rusqlite::Result<_>>().map_err(db_error)
}

/// The schema the migration creates, from a fresh database in memory.
fn expected_schema() -> Result<Vec<SchemaRow>, CoreError> {
    let conn = Connection::open_in_memory().map_err(db_error)?;
    harden(&conn)?;
    conn.execute_batch(MIGRATION).map_err(db_error)?;
    schema(&conn)
}

/// `path` with each suffix appended.
fn side_files<'a>(path: &'a Path, suffixes: &'a [&str]) -> impl Iterator<Item = PathBuf> + 'a {
    suffixes.iter().map(move |suffix| {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        PathBuf::from(name)
    })
}

/// Sets the mode of a newly created file, whatever the umask, and checks it.
fn make_private(file: File, path: &Path) -> Result<(), CoreError> {
    file.set_permissions(Permissions::from_mode(0o600))
        .map_err(|error| io_error(&error, path))?;
    let meta = file.metadata().map_err(|error| io_error(&error, path))?;
    check_private_file(path, &meta, rustix::process::geteuid().as_raw())
}

pub(crate) fn io_error(error: &std::io::Error, path: &Path) -> CoreError {
    match error.kind() {
        ErrorKind::StorageFull | ErrorKind::QuotaExceeded => CoreError::DiskFull,
        ErrorKind::ReadOnlyFilesystem => CoreError::ReadOnly,
        kind => CoreError::Io(format!("{kind}: {}", path.display())),
    }
}

/// An error of a commit. SQLite writes the mark that makes a transaction count
/// as the last part of it, so a transaction for which there was no space is not
/// made. After any other failure of the disk, the mark may be there or not.
fn commit_error(error: rusqlite::Error) -> CoreError {
    let no_space = error.sqlite_error_code() == Some(ErrorCode::DiskFull);
    match db_error(error) {
        CoreError::DiskFull if !no_space => {
            CoreError::OutcomeUnknown("there was no space for the index of the log".to_owned())
        }
        CoreError::Io(cause) => CoreError::OutcomeUnknown(cause),
        error => error,
    }
}

/// Keeps SQLite's own message out: it can quote stored values.
fn db_error(error: rusqlite::Error) -> CoreError {
    use rusqlite::Error;

    match error {
        Error::SqliteFailure(failure, _) => match failure.code {
            ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked => CoreError::Busy,
            // The statements are constants, so a plain SQL error means the
            // tables are not the ones this build created.
            ErrorCode::NotADatabase | ErrorCode::DatabaseCorrupt | ErrorCode::Unknown => {
                NOT_A_VAULT
            }
            ErrorCode::ConstraintViolation => CoreError::Integrity("database constraint violated"),
            ErrorCode::DiskFull => CoreError::DiskFull,
            ErrorCode::ReadOnly => CoreError::ReadOnly,
            // The index of the write-ahead log could not be made larger.
            _ if failure.extended_code.get() == ffi::SQLITE_IOERR_SHMSIZE => CoreError::DiskFull,
            _ => {
                let what = match failure.code {
                    ErrorCode::SystemIoFailure => {
                        "the disk failed, was removed, or is over its quota"
                    }
                    ErrorCode::CannotOpen => "a file of the vault cannot be opened or created",
                    _ => "the database cannot be used",
                };
                CoreError::Io(format!("{what} (SQLite error {})", failure.extended_code))
            }
        },
        Error::FromSqlConversionFailure(..)
        | Error::IntegralValueOutOfRange(..)
        | Error::InvalidColumnType(..)
        | Error::Utf8Error(..) => MALFORMED,
        Error::SqlInputError { .. } => NOT_A_VAULT,
        _ => CoreError::Io("database error".to_owned()),
    }
}

#[cfg(test)]
thread_local! {
    /// How many transactions this thread has begun.
    pub(crate) static TRANSACTIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::PathBuf;

    use sha2::{Digest, Sha256};

    use super::*;

    fn temp_db() -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("vault.db");
        (tmp, path)
    }

    fn write_private(path: &Path, bytes: &[u8]) {
        fs::write(path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn vault(id: Id) -> VaultRow {
        VaultRow {
            id,
            sealed_meta: vec![1, 2, 3],
            current_key_version: 1,
            deleted: false,
        }
    }

    fn item(id: Id, vault_id: Id) -> ItemRow {
        ItemRow {
            id,
            vault_id,
            revision: 1,
            key_version: 1,
            sealed_item_key: vec![4; 72],
            sealed_content: vec![5; 100],
            author_id: Id([9; 16]),
            deleted: false,
        }
    }

    /// [`Store::open`] compares the schema of a file, text for text, with what the
    /// migration creates. So after any change of its `CREATE` statements, even of a
    /// comment or a space in one, no vault made before would open.
    ///
    /// If this fails, undo the change. A new schema needs a new `SCHEMA_VERSION`, and
    /// a way to bring existing vaults to it; only then does a new hash belong here.
    #[test]
    fn schema_is_pinned() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(MIGRATION).unwrap();
        let id: i64 = conn
            .pragma_query_value(None, "application_id", |row| row.get(0))
            .unwrap();
        let version = schema_version(&conn).unwrap();
        let mut text = format!("{id} {version:?}\n");
        for row in schema(&conn).unwrap() {
            text.push_str(&format!("{row:?}\n"));
        }
        let hash: String = Sha256::digest(&text)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(
            hash, "5f8914610e190de275cf3d3c632f655fdd5515dd7c53245a96c2fd5dccf2a28f",
            "the schema is now:\n{text}"
        );
    }

    #[test]
    fn create_refuses_existing_file() {
        let (tmp, path) = temp_db();
        write_private(&path, b"keep me");
        assert!(matches!(Store::create(&path), Err(CoreError::Io(_))));
        assert_eq!(fs::read(&path).unwrap(), b"keep me");

        // A dangling symlink must not be written through.
        let link = tmp.path().join("link.db");
        let target = tmp.path().join("target.db");
        symlink(&target, &link).unwrap();
        assert!(Store::create(&link).is_err());
        assert!(!target.exists());
    }

    #[test]
    fn create_refuses_leftover_side_files() {
        for suffix in ["-wal", "-shm", "-journal"] {
            let (tmp, path) = temp_db();
            write_private(&tmp.path().join(format!("vault.db{suffix}")), b"old");
            assert!(matches!(Store::create(&path), Err(CoreError::Io(_))));
            assert!(!path.exists());
        }
    }

    #[test]
    fn open_refuses_missing_file() {
        let (_tmp, path) = temp_db();
        assert!(matches!(Store::open(&path), Err(CoreError::NotFound)));
        assert!(!path.exists());
    }

    #[test]
    fn open_refuses_symlink() {
        let (tmp, path) = temp_db();
        drop(Store::create(&path).unwrap());
        let link = tmp.path().join("link.db");
        symlink(&path, &link).unwrap();
        assert!(Store::open(&link).is_err());
    }

    #[test]
    fn open_rejects_corrupt_db() {
        let (_tmp, path) = temp_db();
        write_private(&path, &[0xAB; 4096]);
        assert!(matches!(Store::open(&path), Err(CoreError::Integrity(_))));
        assert_eq!(fs::read(&path).unwrap(), [0xAB; 4096]);
    }

    #[test]
    fn open_rejects_empty_file_and_does_not_initialise_it() {
        let (_tmp, path) = temp_db();
        write_private(&path, b"");
        assert!(matches!(Store::open(&path), Err(CoreError::Integrity(_))));
        assert_eq!(fs::read(&path).unwrap(), b"");
    }

    #[test]
    fn open_rejects_truncated_db_and_leaves_it() {
        let (_tmp, path) = temp_db();
        let mut store = Store::create(&path).unwrap();
        let vault_id = Id([1; 16]);
        store
            .tx(|tx| (0..64).try_for_each(|seq| tx.append_log(vault_id, seq, &[7; 1024])))
            .unwrap();
        drop(store);
        let bytes = fs::read(&path).unwrap();
        for len in [100, 4096, bytes.len() / 2, bytes.len() - 4096] {
            write_private(&path, &bytes[..len]);
            assert!(
                matches!(Store::open(&path), Err(CoreError::Integrity(_))),
                "{len}"
            );
            assert_eq!(fs::read(&path).unwrap(), bytes[..len], "{len}");
        }
    }

    #[test]
    fn open_rejects_a_database_of_something_else() {
        let (_tmp, path) = temp_db();
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch("CREATE TABLE notes (text TEXT);")
            .unwrap();
        drop(conn);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let before = fs::read(&path).unwrap();
        assert!(matches!(Store::open(&path), Err(CoreError::Integrity(_))));
        assert_eq!(fs::read(&path).unwrap(), before);
    }

    /// A database built by someone else: `sql`, with our application id and
    /// the right version row, then opened.
    fn open_crafted(sql: &str) {
        let (_tmp, path) = temp_db();
        write_private(&path, b"");
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(sql).unwrap();
        drop(conn);
        let before = fs::read(&path).unwrap();
        assert!(
            matches!(Store::open(&path), Err(e) if e == NOT_A_VAULT),
            "{sql}"
        );
        assert_eq!(fs::read(&path).unwrap(), before, "{sql}");
    }

    /// The migration with one change.
    fn altered(from: &str, to: &str) -> String {
        assert!(MIGRATION.contains(from), "{from}");
        MIGRATION.replacen(from, to, 1)
    }

    #[test]
    fn open_rejects_fts5_meta_table() {
        open_crafted(
            "PRAGMA application_id = 1297109809;
             CREATE VIRTUAL TABLE meta USING fts5(key, value);
             INSERT INTO meta VALUES ('schema_version', x'00000002');",
        );
    }

    #[test]
    fn open_rejects_extra_table() {
        for extra in [
            "CREATE TABLE more (a)",
            "CREATE VIRTUAL TABLE t3 USING fts4(a)",
            "CREATE VIRTUAL TABLE r USING rtree(id, x0, x1)",
            "CREATE VIEW v AS SELECT 1",
            "CREATE INDEX extra ON items (lower(hex(sealed_content)))",
            "CREATE TRIGGER t AFTER INSERT ON items BEGIN SELECT 1; END",
        ] {
            open_crafted(&format!("{MIGRATION}{extra};"));
        }
    }

    #[test]
    fn open_rejects_altered_column() {
        open_crafted(&altered("sealed_keys BLOB NOT NULL", "sealed_keys BLOB"));
        open_crafted(&altered("CHECK (level IN (1, 2, 3))", ""));
        open_crafted(&altered("PRIMARY KEY (vault_id, id)", "PRIMARY KEY (id)"));
    }

    #[test]
    fn open_rejects_wrong_application_id() {
        open_crafted(&altered(
            "application_id = 1297109809",
            "application_id = 0",
        ));
        open_crafted(&altered(
            "application_id = 1297109809",
            "application_id = 7",
        ));
    }

    #[test]
    fn rejection_leaves_the_main_file_alone_with_a_pending_wal() {
        let (tmp, path) = temp_db();
        drop(Store::create(&path).unwrap());
        let writer = Connection::open(&path).unwrap();
        writer
            .execute_batch("PRAGMA wal_autocheckpoint = 0; CREATE TABLE more (a);")
            .unwrap();
        // Copied while the writer is open, so the change is only in the WAL.
        let copy = tmp.path().join("copy.db");
        let copy_wal = tmp.path().join("copy.db-wal");
        let main = fs::read(&path).unwrap();
        let wal = fs::read(tmp.path().join("vault.db-wal")).unwrap();
        assert!(!wal.is_empty());
        write_private(&copy, &main);
        write_private(&copy_wal, &wal);

        assert!(matches!(Store::open(&copy), Err(e) if e == NOT_A_VAULT));
        assert_eq!(fs::read(&copy).unwrap(), main);
        assert_eq!(fs::read(&copy_wal).unwrap(), wal);
    }

    #[test]
    fn open_rejects_hardlinked_db() {
        let (tmp, path) = temp_db();
        drop(Store::create(&path).unwrap());
        fs::hard_link(&path, tmp.path().join("second-name")).unwrap();
        assert!(matches!(Store::open(&path), Err(CoreError::Io(m)) if m.contains("hard link")));
    }

    #[test]
    fn open_rejects_loose_mode() {
        let (_tmp, path) = temp_db();
        drop(Store::create(&path).unwrap());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(matches!(Store::open(&path), Err(CoreError::Io(_))));
    }

    #[test]
    fn open_rejects_a_journal() {
        let (tmp, path) = temp_db();
        drop(Store::create(&path).unwrap());
        let journal = tmp.path().join("vault.db-journal");
        write_private(&journal, b"planted");
        let before = fs::read(&path).unwrap();
        assert!(matches!(Store::open(&path), Err(CoreError::Io(m)) if m.contains("journal")));
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(fs::read(&journal).unwrap(), b"planted");
    }

    #[test]
    fn a_rolled_back_transaction_cannot_go_on() {
        let (_tmp, path) = temp_db();
        let mut store = Store::create(&path).unwrap();
        let (a, b) = (Id([1; 16]), Id([2; 16]));
        let result = store.tx(|tx| {
            tx.put_vault(&vault(a))?;
            // What SQLite does by itself after, say, a full disk.
            tx.0.execute_batch("ROLLBACK").unwrap();
            assert_eq!(tx.put_vault(&vault(b)), Err(ABORTED));
            assert_eq!(tx.get_vault(a), Err(ABORTED));
            assert_eq!(tx.list_vaults(), Err(ABORTED));
            // Swallowing the errors does not get a commit.
            Ok(())
        });
        assert_eq!(result, Err(ABORTED));
        assert!(store.tx(|tx| tx.list_vaults()).unwrap().is_empty());
    }

    #[test]
    fn items_are_found_by_index() {
        let (_tmp, path) = temp_db();
        let store = Store::create(&path).unwrap();
        for (query, expected) in [
            (VAULT_ITEMS, "SEARCH items USING INDEX"),
            // Without reading what the rows hold.
            (VAULTS_WITH_ITEM, "SCAN items USING COVERING INDEX"),
        ] {
            let plan: String = store
                .conn
                .query_row(&format!("EXPLAIN QUERY PLAN {query}"), [[0u8; 16]], |row| {
                    row.get(3)
                })
                .unwrap();
            assert!(plan.contains(expected), "{plan}");
        }
    }

    #[test]
    fn open_rejects_unknown_schema_version() {
        const NEWER: &str = "UPDATE meta SET value = x'00000003' WHERE key = 'schema_version';";
        const OLDER: &str = "UPDATE meta SET value = x'00000001' WHERE key = 'schema_version';";
        // What was different in version 1.
        const V1_ITEMS: &str = "DROP TABLE items;
            CREATE TABLE items (
                id BLOB NOT NULL PRIMARY KEY, created INT NOT NULL, updated INT NOT NULL
            ) STRICT;
            CREATE INDEX items_by_vault ON items (id);";
        for (change, expected) in [
            (NEWER.to_owned(), CoreError::UnsupportedVersion),
            (OLDER.to_owned(), CoreError::UnsupportedVersion),
            (format!("{OLDER} {V1_ITEMS}"), CoreError::UnsupportedVersion),
            // Another version probably has other tables too.
            (
                format!("{NEWER} CREATE TABLE more (a INT) STRICT;"),
                CoreError::UnsupportedVersion,
            ),
            // But something on `meta` itself means that it is not trusted.
            (
                format!("{NEWER} CREATE INDEX i ON meta (lower(key));"),
                NOT_A_VAULT,
            ),
        ] {
            let (_tmp, path) = temp_db();
            let store = Store::create(&path).unwrap();
            store.conn.execute_batch(&change).unwrap();
            drop(store);
            let before = fs::read(&path).unwrap();
            assert_eq!(Store::open(&path).err(), Some(expected), "{change}");
            assert_eq!(fs::read(&path).unwrap(), before);
        }
    }

    #[test]
    fn connections_are_hardened() {
        let (_tmp, path) = temp_db();
        for store in [Store::create(&path).unwrap(), Store::open(&path).unwrap()] {
            let pragma = |name: &str| -> i64 {
                store
                    .conn
                    .pragma_query_value(None, name, |row| row.get(0))
                    .unwrap()
            };
            assert_eq!(pragma("foreign_keys"), 1);
            assert_eq!(pragma("secure_delete"), 1);
            assert_eq!(pragma("synchronous"), 2);
            assert_eq!(pragma("busy_timeout"), 5000);
            assert_eq!(pragma("trusted_schema"), 0);
            assert_eq!(pragma("cell_size_check"), 1);
            assert_eq!(pragma("journal_size_limit"), 0);
            assert_eq!(pragma("application_id"), APPLICATION_ID);
            let journal: String = store
                .conn
                .pragma_query_value(None, "journal_mode", |row| row.get(0))
                .unwrap();
            assert_eq!(journal, "wal");
        }
    }

    #[test]
    fn rows_roundtrip_and_replace() {
        let (_tmp, path) = temp_db();
        let mut store = Store::create(&path).unwrap();
        let (v1, v2, i1, i2) = (Id([1; 16]), Id([2; 16]), Id([3; 16]), Id([4; 16]));
        let mut account = AccountRow {
            id: Id([7; 16]),
            kdf: KdfParams::DEFAULT,
            salt: [1; 16],
            sealed_keys: vec![2; 96],
            x25519_pub: [3; 32],
            ed25519_pub: [4; 32],
        };
        let wrap = WrapRow {
            vault_id: v1,
            key_version: u32::MAX,
            member_id: Id([7; 16]),
            recipient_x25519: [3; 32],
            level: Level::Manage,
            commitment: [5; 32],
            wrapped: vec![6; 80],
            signer_id: Id([7; 16]),
            signature: [8; 64],
        };
        store
            .tx(|tx| {
                assert_eq!(tx.get_account()?, None);
                assert_eq!(tx.get_vault(v1)?, None);
                assert_eq!(tx.vaults_with_item(i1)?, []);
                assert_eq!(tx.get_head(v1)?, None);
                tx.put_account(&account)?;
                tx.put_vault(&vault(v2))?;
                tx.put_vault(&vault(v1))?;
                tx.put_wrap(&wrap)?;
                tx.put_item(&item(i2, v2))?;
                tx.put_item(&item(i1, v1))?;
                tx.put_head(v1, 1, &[1; 32])
            })
            .unwrap();
        drop(store);

        let mut store = Store::open(&path).unwrap();
        account.sealed_keys = vec![9; 96];
        store
            .tx(|tx| {
                tx.put_account(&account)?;
                assert_eq!(tx.get_account()?.as_ref(), Some(&account));
                assert_eq!(tx.list_vaults()?, [vault(v1), vault(v2)]);
                assert_eq!(
                    tx.get_wrap(v1, u32::MAX, Id([7; 16]))?.as_ref(),
                    Some(&wrap)
                );
                assert_eq!(tx.get_wrap(v1, 1, Id([7; 16]))?, None);
                assert_eq!(tx.list_wraps(v1)?, std::slice::from_ref(&wrap));
                assert!(tx.list_wraps(v2)?.is_empty());
                assert_eq!(tx.list_items(None)?, [item(i1, v1), item(i2, v2)]);
                assert_eq!(tx.list_items(Some(v2))?, [item(i2, v2)]);

                let mut changed = item(i1, v1);
                changed.revision = 2;
                changed.sealed_content = Vec::new();
                changed.deleted = true;
                tx.put_item(&changed)?;
                assert_eq!(tx.list_items(Some(v1))?, [changed.clone()]);

                // The same id in another vault is another item.
                assert_eq!(tx.vaults_with_item(i1)?, [v1]);
                tx.put_item(&item(i1, v2))?;
                assert_eq!(tx.vaults_with_item(i1)?, [v1, v2]);
                assert_eq!(tx.list_items(Some(v1))?, [changed.clone()]);
                assert_eq!(tx.list_items(Some(v2))?, [item(i1, v2), item(i2, v2)]);
                assert_eq!(tx.list_items(None)?, [changed, item(i1, v2), item(i2, v2)]);

                tx.put_head(v1, 2, &[2; 32])?;
                assert_eq!(
                    tx.get_head(v1)?,
                    Some(HeadRow {
                        len: 2,
                        head: [2; 32]
                    })
                );

                tx.delete_vault(v1)?;
                assert!(tx.get_vault(v1)?.unwrap().deleted);
                assert_eq!(tx.delete_vault(Id([0; 16])), Err(CoreError::NotFound));
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn rejects_second_account_and_orphan_rows() {
        let (_tmp, path) = temp_db();
        let mut store = Store::create(&path).unwrap();
        let row = |id| AccountRow {
            id,
            kdf: KdfParams::DEFAULT,
            salt: [0; 16],
            sealed_keys: Vec::new(),
            x25519_pub: [0; 32],
            ed25519_pub: [0; 32],
        };
        store.tx(|tx| tx.put_account(&row(Id([1; 16])))).unwrap();
        assert!(matches!(
            store.tx(|tx| tx.put_account(&row(Id([2; 16])))),
            Err(CoreError::Integrity(_))
        ));
        assert!(matches!(
            store.tx(|tx| tx.put_item(&item(Id([3; 16]), Id([4; 16])))),
            Err(CoreError::Integrity(_))
        ));
    }

    #[test]
    fn malformed_stored_values_are_integrity_errors() {
        let (_tmp, path) = temp_db();
        let mut store = Store::create(&path).unwrap();
        store
            .conn
            .execute_batch(
                "PRAGMA ignore_check_constraints = ON;
                 INSERT INTO vaults VALUES (x'00', x'', 1, 0);",
            )
            .unwrap();
        assert!(matches!(
            store.tx(|tx| tx.list_vaults()),
            Err(CoreError::Integrity(_))
        ));
    }

    #[test]
    fn tx_rolls_back_on_error() {
        let (_tmp, path) = temp_db();
        let mut store = Store::create(&path).unwrap();
        let id = Id([1; 16]);
        let result: Result<(), CoreError> = store.tx(|tx| {
            tx.put_vault(&vault(id))?;
            tx.append_log(id, 0, b"entry")?;
            Err(CoreError::InvalidInput("stop"))
        });
        assert_eq!(result, Err(CoreError::InvalidInput("stop")));
        store
            .tx(|tx| {
                assert_eq!(tx.get_vault(id)?, None);
                assert!(tx.load_log(id)?.is_empty());
                Ok(())
            })
            .unwrap();
    }

    fn names(tmp: &tempfile::TempDir) -> Vec<String> {
        let entries = fs::read_dir(tmp.path()).unwrap();
        let mut names: Vec<_> = entries
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn unchanging_database_is_read_and_never_written() {
        let tmp = tempfile::tempdir().unwrap();
        // Every character that means something in a URI.
        let path = tmp.path().join("a?b#c%41&d=e f:\u{e9}");
        let mut store = Store::create(&path).unwrap();
        store.tx(|tx| tx.put_vault(&vault(Id([1; 16])))).unwrap();
        assert!(store.is_writable());
        store.close().unwrap();
        let bytes = fs::read(&path).unwrap();

        let mut store = Store::open_as_if_read_only(&path);
        assert!(!store.is_writable());
        let found = store.read(|tx| tx.get_vault(Id([1; 16]))).unwrap();
        assert_eq!(found, Some(vault(Id([1; 16]))));
        let put = |tx: &Tx<'_>| tx.put_vault(&vault(Id([2; 16])));
        assert_eq!(store.read(put), Err(CoreError::ReadOnly));
        assert_eq!(store.tx(put), Err(CoreError::ReadOnly));
        assert_eq!(names(&tmp).len(), 1, "{:?}", names(&tmp));

        // Not two states of it, should someone change it after all.
        let mut other = Store::open(&path).unwrap();
        other.tx(put).unwrap();
        other.close().unwrap();
        assert_eq!(store.read(|tx| tx.list_vaults()), Err(CoreError::Busy));
        assert_eq!(
            store.read(|_| Err::<(), _>(NOT_A_VAULT)),
            Err(CoreError::Busy)
        );
        drop(store);
        assert_ne!(fs::read(&path).unwrap(), bytes);
    }

    /// The same checks as ever.
    #[test]
    fn every_mode_refuses_what_is_not_a_vault() {
        let (_tmp, path) = temp_db();
        drop(Store::create(&path).unwrap());
        let good = fs::read(&path).unwrap();
        let sql = |sql: &str| {
            write_private(&path, &good);
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(sql).unwrap();
            conn.pragma_update_and_check(None, "wal_checkpoint", "truncate", |_| Ok(()))
                .unwrap();
            drop(conn);
            fs::read(&path).unwrap()
        };
        for (bytes, expected) in [
            (vec![0xAB; 4096], NOT_A_VAULT),
            (good[..good.len() - 4096].to_vec(), NOT_A_VAULT),
            (sql("CREATE TABLE more (a)"), NOT_A_VAULT),
            (sql("PRAGMA application_id = 7"), NOT_A_VAULT),
            (
                sql("UPDATE meta SET value = x'00000009'"),
                CoreError::UnsupportedVersion,
            ),
        ] {
            write_private(&path, &bytes);
            for mode in [Mode::Shared, Mode::Alone, Mode::Unchanging] {
                let found = Store::open_as(&path, mode).err();
                assert_eq!(found.as_ref(), Some(&expected), "{mode:?}");
                assert_eq!(fs::read(&path).unwrap(), bytes, "{mode:?}");
            }
        }
    }

    #[test]
    fn database_opened_alone_needs_no_index_file() {
        let (tmp, path) = temp_db();
        let mut store = Store::create(&path).unwrap();
        store.tx(|tx| tx.put_vault(&vault(Id([1; 16])))).unwrap();
        // Another program that was killed: its changes are only in the log.
        let (main, wal) = (path.clone(), tmp.path().join("vault.db-wal"));
        let (main, wal) = (fs::read(main).unwrap(), fs::read(wal).unwrap());
        assert!(!wal.is_empty());
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("vault.db");
        write_private(&path, &main);
        write_private(&tmp.path().join("vault.db-wal"), &wal);

        let mut store = Store {
            conn: Store::open_as(&path, Mode::Alone).unwrap(),
            unchanging: None,
        };
        assert!(store.is_writable());
        assert_eq!(store.read(|tx| tx.list_vaults()).unwrap().len(), 1);
        store.tx(|tx| tx.put_vault(&vault(Id([2; 16])))).unwrap();
        assert_eq!(names(&tmp), ["vault.db", "vault.db-wal"]);
        // Nobody else has to do without the index that is missing.
        assert_eq!(Store::open(&path).err(), Some(CoreError::Busy));
        drop(store);
        let mut store = Store::open(&path).unwrap();
        assert_eq!(store.read(|tx| tx.list_vaults()).unwrap().len(), 2);
    }

    #[test]
    fn log_that_is_not_empty_needs_a_directory_to_write_in() {
        let (tmp, path) = temp_db();
        assert_eq!(needed_side_file(&path), Ok(None));
        let wal = tmp.path().join("vault.db-wal");
        write_private(&wal, b"");
        assert_eq!(needed_side_file(&path), Ok(None));
        write_private(&wal, b"x");
        assert_eq!(
            needed_side_file(&path),
            Ok(Some(SideFile::Log(wal.clone())))
        );
        fs::remove_file(&wal).unwrap();
        let shm = tmp.path().join("vault.db-shm");
        write_private(&shm, b"");
        assert_eq!(needed_side_file(&path), Ok(Some(SideFile::Index(shm))));
    }

    #[test]
    fn reading_does_not_wait_for_a_writer() {
        let (_tmp, path) = temp_db();
        let mut writer = Store::create(&path).unwrap();
        let mut reader = Store::open(&path).unwrap();
        reader.conn.busy_timeout(Duration::ZERO).unwrap();
        let count = |tx: &Tx<'_>| Ok(tx.list_vaults()?.len());
        let put = |n: u8| move |tx: &Tx<'_>| tx.put_vault(&vault(Id([n; 16])));
        writer
            .tx(|tx| {
                put(1)(tx)?;
                assert_eq!(reader.read(count), Ok(0));
                Ok(())
            })
            .unwrap();
        // One state, whatever is written meanwhile, and nothing on top of it.
        let result = reader.read(|tx| {
            assert_eq!(count(tx), Ok(1));
            writer.tx(put(2)).unwrap();
            assert_eq!(count(tx), Ok(1));
            put(3)(tx)
        });
        assert_eq!(result, Err(CoreError::Busy));
        assert_eq!(reader.read(count), Ok(2));
    }

    /// Whether something was saved must not be claimed wrongly.
    #[test]
    fn disk_errors_tell_whether_anything_was_changed() {
        let error =
            |code| rusqlite::Error::SqliteFailure(ffi::Error::new(code), Some("detail".into()));
        for (code, during, at_commit_unknown) in [
            (ffi::SQLITE_FULL, CoreError::DiskFull, false),
            (ffi::SQLITE_IOERR_SHMSIZE, CoreError::DiskFull, true),
            (ffi::SQLITE_READONLY, CoreError::ReadOnly, false),
            (ffi::SQLITE_READONLY_DIRECTORY, CoreError::ReadOnly, false),
            (ffi::SQLITE_BUSY, CoreError::Busy, false),
            (
                ffi::SQLITE_IOERR_FSYNC,
                CoreError::Io(
                    "the disk failed, was removed, or is over its quota (SQLite error 1034)"
                        .to_owned(),
                ),
                true,
            ),
        ] {
            assert_eq!(db_error(error(code)), during);
            let at_commit = commit_error(error(code));
            if at_commit_unknown {
                assert!(matches!(at_commit, CoreError::OutcomeUnknown(_)), "{code}");
            } else {
                assert_eq!(at_commit, during);
            }
            assert!(!format!("{during} {at_commit}").contains("detail"));
        }
    }

    #[test]
    fn append_log_rejects_duplicate_seq() {
        let (_tmp, path) = temp_db();
        let mut store = Store::create(&path).unwrap();
        let (a, b) = (Id([1; 16]), Id([2; 16]));
        store
            .tx(|tx| {
                tx.append_log(a, 1, b"one")?;
                tx.append_log(a, 0, b"zero")?;
                tx.append_log(b, 0, b"other vault")
            })
            .unwrap();
        assert!(matches!(
            store.tx(|tx| tx.append_log(a, 1, b"again")),
            Err(CoreError::Integrity(_))
        ));
        let log = store.tx(|tx| tx.load_log(a)).unwrap();
        assert_eq!(log, [(0, b"zero".to_vec()), (1, b"one".to_vec())]);
    }

    #[test]
    fn a_held_write_lock_is_busy() {
        let (_tmp, path) = temp_db();
        let mut first = Store::create(&path).unwrap();
        let mut second = Store::open(&path).unwrap();
        second.conn.busy_timeout(Duration::ZERO).unwrap();
        first
            .tx(|_| {
                // The lock is taken at BEGIN, before anything is written.
                assert_eq!(second.tx(|_| Ok(())), Err(CoreError::Busy));
                Ok(())
            })
            .unwrap();
        second.tx(|_| Ok(())).unwrap();
    }

    #[test]
    fn concurrent_writers_keep_log_valid() {
        let (_tmp, path) = temp_db();
        drop(Store::create(&path).unwrap());
        let vault_id = Id([1; 16]);
        let start = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            for _ in 0..2 {
                scope.spawn(|| {
                    let mut store = Store::open(&path).unwrap();
                    start.wait();
                    for _ in 0..50 {
                        loop {
                            let mut entered = false;
                            let appended = store.tx(|tx| {
                                entered = true;
                                let next = tx.load_log(vault_id)?.len() as u64;
                                tx.append_log(vault_id, next, &next.to_be_bytes())
                            });
                            match appended {
                                Ok(()) => break,
                                // The write lock is taken at BEGIN, so a
                                // transaction that got in cannot lose it.
                                Err(CoreError::Busy) if !entered => std::thread::yield_now(),
                                Err(other) => panic!("{other:?}"),
                            }
                        }
                    }
                });
            }
        });
        let mut store = Store::open(&path).unwrap();
        let log = store.tx(|tx| tx.load_log(vault_id)).unwrap();
        let expected: Vec<_> = (0..100u64)
            .map(|seq| (seq, seq.to_be_bytes().to_vec()))
            .collect();
        assert_eq!(log, expected);
        let (count, min, max): (i64, i64, i64) = store
            .conn
            .query_row(
                "SELECT count(DISTINCT seq), min(seq), max(seq) FROM vault_log",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!((count, min, max), (100, 0, 99));
    }

    fn wal_len(path: &Path) -> u64 {
        let mut wal = path.as_os_str().to_owned();
        wal.push("-wal");
        fs::metadata(PathBuf::from(wal)).map_or(0, |meta| meta.len())
    }

    #[test]
    fn checkpoint_truncates_the_wal() {
        let (_tmp, path) = temp_db();
        let mut store = Store::create(&path).unwrap();
        store.tx(|tx| tx.put_vault(&vault(Id([1; 16])))).unwrap();
        assert!(wal_len(&path) > 0);
        store.checkpoint().unwrap();
        assert_eq!(wal_len(&path), 0);
        // The data is in the main file now.
        assert!(store.tx(|tx| tx.get_vault(Id([1; 16]))).unwrap().is_some());
    }

    #[test]
    fn close_folds_the_wal_into_the_file() {
        let (tmp, path) = temp_db();
        let mut store = Store::create(&path).unwrap();
        store.tx(|tx| tx.put_vault(&vault(Id([1; 16])))).unwrap();
        store.close().unwrap();
        for suffix in ["-wal", "-shm"] {
            assert!(!tmp.path().join(format!("vault.db{suffix}")).exists());
        }
        // A copy of the main file alone holds everything.
        let copy = tmp.path().join("copy.db");
        fs::copy(&path, &copy).unwrap();
        fs::set_permissions(&copy, fs::Permissions::from_mode(0o600)).unwrap();
        let mut copy = Store::open(&copy).unwrap();
        assert!(copy.tx(|tx| tx.get_vault(Id([1; 16]))).unwrap().is_some());
    }
}
