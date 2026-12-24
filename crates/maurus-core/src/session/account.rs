//! The account: `init`, `unlock`, the Secret Key file and password changes.

use std::fs::{self, File, Metadata, OpenOptions, TryLockError};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use maurus_crypto::{AccountKeys, KdfParams, PublicIdentity, Salt, SecretKey, derive};
use rustix::fs::{CWD, RenameFlags, renameat_with};
use rustix::io::Errno;
use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::vaults::{DEFAULT_VAULT, create_vault_in};
use super::{KeyCache, Me, Session};
use crate::datadir::check_private_file;
use crate::store::io_error;
use crate::{AccountRow, CoreError, DataDir, Id, Store};

/// `init` builds the database under this and a random id.
const TEMP_PREFIX: &str = "vault.db.init-";
/// The files SQLite may keep next to a database.
const SIDE_SUFFIXES: [&str; 3] = ["-wal", "-shm", "-journal"];
/// The longest `secret-key` file read. The display form is 36 characters.
const MAX_SECRET_KEY_FILE: usize = 128;
const KDF_OUT_OF_RANGE: CoreError =
    CoreError::Integrity("stored key derivation parameters are out of range");

/// Steps of `init`; tests inject a failure after each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InitStage {
    StoreCreated,
    AccountStored,
    VaultCreated,
    StoreClosed,
    SecretKeyWritten,
    SecretKeySynced,
    Renamed,
    RenameSynced,
    PermissionsChecked,
    Reopened,
}

/// What tests do to a running `init`, and what they see of it.
#[cfg(test)]
#[derive(Default)]
struct Hooks {
    fail_at: Option<InitStage>,
    /// Writes a private file there after the stage, as another process might.
    plant_at: Option<(InitStage, PathBuf)>,
    /// For each `sync_dir`: whether `secret-key` and `vault.db` existed.
    syncs: Vec<(bool, bool)>,
    /// Runs once in `change_password`, after the key derivation and before
    /// the transaction that stores the result.
    before_password_commit: Option<Box<dyn FnOnce()>>,
}

#[cfg(test)]
thread_local! {
    static HOOKS: std::cell::RefCell<Hooks> = std::cell::RefCell::default();
}

/// Fails at `stage` when a test asked for it; a no-op otherwise.
#[cfg_attr(
    not(test),
    expect(clippy::unnecessary_wraps, reason = "a no-op outside tests")
)]
fn fault(stage: InitStage) -> Result<(), CoreError> {
    #[cfg(test)]
    HOOKS.with_borrow(|hooks| {
        if let Some((at, path)) = &hooks.plant_at
            && *at == stage
        {
            tests::write_private(path, b"planted");
        }
        if hooks.fail_at == Some(stage) {
            return Err(CoreError::Io("injected failure".to_owned()));
        }
        Ok(())
    })?;
    let _ = stage;
    Ok(())
}

/// The outcome of [`Session::change_password`]: the new password is in effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "warn the user if the write-ahead log could not be truncated"]
pub struct PasswordChanged {
    /// Whether the write-ahead log was truncated. If not, because another
    /// connection was reading, it may still hold the account keys sealed under
    /// the old password until a later change truncates it.
    pub wal_truncated: bool,
}

impl Session {
    /// Creates the data directory, a new account and its `Personal` vault.
    ///
    /// The database is built under a temporary name in the data directory and
    /// closed. Then the Secret Key is written to `secret-key` (mode 0600,
    /// never over an existing file) as its display form and a newline and
    /// flushed to disk, and only then is the database renamed to `vault.db`
    /// (never over an existing file). So a `vault.db` always has its Secret
    /// Key, even after a crash. On any failure, everything this call created
    /// is removed.
    ///
    /// A crash can leave `vault.db.init-*` files. A later `init` removes them,
    /// but only if there is neither a `vault.db` nor a `secret-key`. A lock on
    /// the directory keeps it from removing those of an `init` still running.
    ///
    /// Returns the open session and the Secret Key, for the emergency kit.
    ///
    /// # Errors
    /// [`CoreError::InvalidInput`] for an empty password or parameters out of
    /// range; [`CoreError::Io`] if `vault.db` already exists or the directory
    /// is not secure; [`CoreError::IncompleteInit`] if `vault.db` is empty, or
    /// missing while `secret-key` or a SQLite side file is there;
    /// [`CoreError::Integrity`] if `vault.db` holds vault data but no account;
    /// [`CoreError::OutOfMemory`]; [`CoreError::Busy`] if another `init` is
    /// running in the directory; other errors of the steps above.
    pub fn init(
        dir: &DataDir,
        password: &SecretString,
        params: KdfParams,
    ) -> Result<(Session, SecretKey), CoreError> {
        params
            .validate()
            .map_err(|_| CoreError::InvalidInput("invalid key derivation parameters"))?;
        if password.expose_secret().is_empty() {
            return Err(CoreError::InvalidInput("the master password is empty"));
        }
        let mut dir = dir.clone();
        dir.create_secure()?;
        let db_path = dir.db_path();
        let sk_path = dir.secret_key_path();
        // Held until this function returns.
        let _lock = lock_dir(&dir.root)?;
        refuse_existing(&db_path, &sk_path)?;
        remove_stale(&dir.root);

        let secret_key = SecretKey::generate();
        let salt = Salt::random();
        let derived = derive(password, &salt, &secret_key, &params)?;
        let keys = AccountKeys::generate();
        let public = keys.public();
        let account_id = Id::random();
        let account = AccountRow {
            id: account_id,
            kdf: params,
            salt: salt.0,
            sealed_keys: keys.seal(&derived.kek, &account_id.0),
            x25519_pub: public.x25519,
            ed25519_pub: public.ed25519,
        };
        drop(derived);

        let temp_path = dir.root.join(format!("{TEMP_PREFIX}{}", Id::random()));
        let mut created = Created::default();
        let me = Me {
            id: account_id,
            keys: &keys,
            public: &public,
        };
        let built = build(
            &me,
            &account,
            &secret_key,
            &temp_path,
            &mut dir,
            &mut created,
        );
        let store = match built {
            Ok(store) => store,
            Err(error) => {
                created.undo(&temp_path, &db_path, &sk_path);
                return Err(match error {
                    // Whatever it was, it is undone.
                    CoreError::OutcomeUnknown(cause) => CoreError::Io(cause),
                    error => error,
                });
            }
        };
        let session = Session {
            dir,
            account_id,
            account,
            keys,
            public,
            secret_key_hash: hash_secret_key(&secret_key),
            store,
            vault_keys: KeyCache::default(),
        };
        Ok((session, secret_key))
    }

    /// Whether `dir` holds an account, as far as can be told without the
    /// password: so that a problem [`Session::unlock`] would find anyway can
    /// be reported before the password is asked for. Does not look for the
    /// Secret Key file ([`Session::check_secret_key`]). Returns whether changes
    /// can be made, as far as can be told without trying.
    ///
    /// # Errors
    /// As [`Session::unlock`], but never [`CoreError::Crypto`].
    pub fn check(dir: &DataDir) -> Result<bool, CoreError> {
        let mut dir = dir.clone();
        dir.check_permissions()?;
        let (store, _) = open_database(&dir.db_path())?;
        Ok(store.is_writable())
    }

    /// Whether the `secret-key` file in `dir` holds a Secret Key at all. Whether
    /// it is the right one takes the password.
    ///
    /// # Errors
    /// [`CoreError::BadSecretKeyFile`] if not; [`CoreError::Crypto`] if there is
    /// no such file; [`CoreError::Io`] if it cannot be read or is not private.
    pub fn check_secret_key(dir: &DataDir) -> Result<(), CoreError> {
        let mut dir = dir.clone();
        dir.check_permissions()?;
        read_secret_key(&dir.secret_key_path()).map(drop)
    }

    /// Opens the account in `dir` with the master password and the Secret Key
    /// in its `secret-key` file.
    ///
    /// Checks the directory's permissions, reads the account, reads and
    /// parses the Secret Key (surrounding whitespace ignored), derives the
    /// keys, unseals the private keys and checks that they match the stored
    /// public keys.
    ///
    /// # Errors
    /// [`CoreError::Crypto`], always with the same message, for a wrong
    /// password and for a missing or wrong Secret Key, or private keys that do
    /// not match the stored public keys; [`CoreError::BadSecretKeyFile`] if the
    /// file holds no Secret Key at all, whatever the password;
    /// [`CoreError::OutOfMemory`] if the memory for the key derivation cannot
    /// be allocated, whatever the password;
    /// [`CoreError::IncompleteInit`] for a database with neither an account
    /// nor any vault data, or an empty file; [`CoreError::UnsupportedVersion`];
    /// [`CoreError::Integrity`] for one that has only lost
    /// the account, or for stored parameters out of range;
    /// [`CoreError::NotFound`] if there is no data directory or database;
    /// [`CoreError::Io`] for insecure permissions, or a file that cannot be read.
    pub fn unlock(dir: &DataDir, password: &SecretString) -> Result<Session, CoreError> {
        let mut dir = dir.clone();
        dir.check_permissions()?;
        let (store, account) = open_database(&dir.db_path())?;
        account.kdf.validate().map_err(|_| KDF_OUT_OF_RANGE)?;
        let secret_key = read_secret_key(&dir.secret_key_path())?;
        let keys = open_account(&account, password, &secret_key)?;
        let public = keys.public();
        Ok(Session {
            dir,
            account_id: account.id,
            account,
            keys,
            public,
            secret_key_hash: hash_secret_key(&secret_key),
            store,
            vault_keys: KeyCache::default(),
        })
    }

    /// Reads the Secret Key from the `secret-key` file again, for the
    /// emergency kit.
    ///
    /// # Errors
    /// [`CoreError::Crypto`] if the file is missing;
    /// [`CoreError::BadSecretKeyFile`]; [`CoreError::Io`];
    /// [`CoreError::Integrity`] if it holds a different key than at unlock.
    pub fn secret_key(&self) -> Result<SecretKey, CoreError> {
        let secret_key = read_secret_key(&self.dir.secret_key_path())?;
        if !bool::from(hash_secret_key(&secret_key).ct_eq(&*self.secret_key_hash)) {
            return Err(CoreError::Integrity(
                "the secret-key file changed since unlock",
            ));
        }
        Ok(secret_key)
    }

    /// Changes the master password.
    ///
    /// `old` is verified again by deriving and unsealing. The private keys are
    /// then sealed under a key derived from `new` with a fresh salt and the
    /// stored parameters raised to at least [`KdfParams::DEFAULT`] (they can
    /// only be raised), in one transaction.
    ///
    /// `Ok` means the new password is in effect, and an `Err` that nothing
    /// changed and the old one still is. The one exception is
    /// [`CoreError::OutcomeUnknown`]: keep both passwords then.
    ///
    /// After the commit the write-ahead log is truncated, so the keys sealed
    /// under the old password do not linger in it. If another connection
    /// prevents that, the result is still `Ok`, with
    /// [`PasswordChanged::wal_truncated`] false.
    ///
    /// # Errors
    /// [`CoreError::Crypto`] if `old` is wrong or the Secret Key file is
    /// missing; [`CoreError::BadSecretKeyFile`]; [`CoreError::InvalidInput`] if `new` is empty;
    /// [`CoreError::OutOfMemory`] if the memory for the key derivation cannot
    /// be allocated;
    /// [`CoreError::Changed`] if the password was changed elsewhere since
    /// unlock, so that `old` no longer opens the account, or during this call;
    /// [`CoreError::Integrity`] if the `secret-key` file was replaced or the
    /// account changed in a way that no password change does;
    /// [`CoreError::Busy`] if another process keeps the
    /// database locked; [`CoreError::DiskFull`]; [`CoreError::ReadOnly`];
    /// [`CoreError::Io`]; [`CoreError::OutcomeUnknown`] (see above).
    pub fn change_password(
        &mut self,
        old: &SecretString,
        new: &SecretString,
    ) -> Result<PasswordChanged, CoreError> {
        if new.expose_secret().is_empty() {
            return Err(CoreError::InvalidInput("the master password is empty"));
        }
        let secret_key = self.secret_key()?;
        let account = self.current_account()?;
        let checked = open_account(&account, old, &secret_key).map_err(|error| match error {
            // `old` opened the account this session knows.
            CoreError::Crypto if account != self.account => CoreError::Changed,
            error => error,
        })?;
        if checked.public() != self.public {
            return Err(CoreError::Crypto);
        }
        drop(checked);

        let params = account.kdf.raised_to(&KdfParams::DEFAULT);
        let salt = Salt::random();
        let derived = derive(new, &salt, &secret_key, &params)?;
        let updated = AccountRow {
            kdf: params,
            salt: salt.0,
            sealed_keys: self.keys.seal(&derived.kek, &account.id.0),
            ..account.clone()
        };
        drop(derived);
        #[cfg(test)]
        if let Some(hook) = HOOKS.with_borrow_mut(|hooks| hooks.before_password_commit.take()) {
            hook();
        }
        self.store.tx(|tx| {
            if still_ours(tx.get_account()?, &account)? != account {
                return Err(CoreError::Changed);
            }
            tx.put_account(&updated)
        })?;
        self.account = updated;
        Ok(PasswordChanged {
            wal_truncated: self.truncate_wal(),
        })
    }

    /// Whether `password` is the master password in effect, as the account is
    /// stored now, not as it was at unlock.
    ///
    /// # Errors
    /// If that cannot be told: [`CoreError::Changed`] if the account was
    /// changed since unlock, as by a password change elsewhere, and `password`
    /// does not open it; [`CoreError::Integrity`] if it was changed in a way
    /// that no password change does, or the Secret Key file was replaced;
    /// [`CoreError::Crypto`] if that file is missing;
    /// [`CoreError::BadSecretKeyFile`]; [`CoreError::OutOfMemory`]; [`CoreError::Busy`]; [`CoreError::Io`].
    pub(crate) fn is_master_password(
        &mut self,
        password: &SecretString,
    ) -> Result<bool, CoreError> {
        let secret_key = self.secret_key()?;
        let account = self.current_account()?;
        match open_account(&account, password, &secret_key) {
            Ok(_) => Ok(true),
            Err(CoreError::Crypto) if account == self.account => Ok(false),
            // Damage to the salt or the sealed keys looks the same without the
            // new password. The next unlock would notice it.
            Err(CoreError::Crypto) => Err(CoreError::Changed),
            Err(error) => Err(error),
        }
    }

    /// This session's account as it is stored now: as at unlock, or as password
    /// changes since can have made it.
    fn current_account(&mut self) -> Result<AccountRow, CoreError> {
        still_ours(self.store.read(|tx| tx.get_account())?, &self.account)
    }
}

/// The account `stored`, if password changes can have made it out of `known`.
fn still_ours(stored: Option<AccountRow>, known: &AccountRow) -> Result<AccountRow, CoreError> {
    let stored = stored
        .filter(|stored| could_follow(stored, known))
        .ok_or(CoreError::Integrity("the account was replaced or damaged"))?;
    // Else every password would seem to be wrong.
    stored.kdf.validate().map_err(|_| KDF_OUT_OF_RANGE)?;
    Ok(stored)
}

/// Whether password changes can have made `new` out of `old`: they keep the
/// account and its public keys, and never lower a key derivation parameter.
fn could_follow(new: &AccountRow, old: &AccountRow) -> bool {
    new.id == old.id
        && new.x25519_pub == old.x25519_pub
        && new.ed25519_pub == old.ed25519_pub
        && new.sealed_keys.len() == old.sealed_keys.len()
        && new.kdf.raised_to(&old.kdf) == new.kdf
}

/// Opens an existing database and reads its account.
fn open_database(db_path: &Path) -> Result<(Store, AccountRow), CoreError> {
    if fs::symlink_metadata(db_path).is_ok_and(|meta| meta.is_file() && meta.len() == 0) {
        return Err(no_account(db_path));
    }
    let mut store = Store::open(db_path)?;
    let account = load_account(&mut store, db_path)?;
    Ok((store, account))
}

/// The account of an existing database.
///
/// A database without one is only an unfinished `init`, which is safe to set
/// aside, if it holds no trace of a vault. Otherwise it is damaged and may
/// hold recoverable data.
fn load_account(store: &mut Store, db_path: &Path) -> Result<AccountRow, CoreError> {
    store.read(|tx| {
        if let Some(account) = tx.get_account()? {
            return Ok(account);
        }
        // Together: any row in vaults, log, heads, key wraps or items.
        if !tx.list_vaults()?.is_empty() || tx.has_rows_without_vault()? {
            return Err(CoreError::Integrity(
                "the account is missing but vault data is present",
            ));
        }
        Err(no_account(db_path))
    })
}

fn no_account(db_path: &Path) -> CoreError {
    CoreError::IncompleteInit(format!(
        "{} is empty. If you had a vault here, look for a backup of the data \
         directory first. Otherwise an earlier mpass init may not have \
         finished: move this file, and secret-key next to it if there is one, \
         to another folder and run mpass init again.",
        db_path.display()
    ))
}

/// Derives the keys and unseals the account. Every failure is the same
/// [`CoreError::Crypto`], except [`CoreError::OutOfMemory`], which comes
/// before the password is tried.
fn open_account(
    account: &AccountRow,
    password: &SecretString,
    secret_key: &SecretKey,
) -> Result<AccountKeys, CoreError> {
    let derived = derive(password, &Salt(account.salt), secret_key, &account.kdf)?;
    let keys = AccountKeys::unseal(&derived.kek, &account.id.0, &account.sealed_keys)
        .map_err(|_| CoreError::Crypto)?;
    let stored = PublicIdentity {
        x25519: account.x25519_pub,
        ed25519: account.ed25519_pub,
    };
    // Fail closed: keys that do not match the stored identity are refused.
    if keys.public() != stored {
        return Err(CoreError::Crypto);
    }
    Ok(keys)
}

/// Reads and parses the `secret-key` file.
///
/// # Errors
/// [`CoreError::Crypto`], the same as for a wrong password, if it is missing;
/// [`CoreError::BadSecretKeyFile`] if it does not parse; [`CoreError::Io`].
fn read_secret_key(path: &Path) -> Result<SecretKey, CoreError> {
    let failed = |error| io_error(&error, path);
    let file = File::open(path).map_err(|error| match error.kind() {
        ErrorKind::NotFound => CoreError::Crypto,
        _ => failed(error),
    })?;
    // The opened file itself: regular, private, one link.
    let meta = file.metadata().map_err(failed)?;
    check_private_file(path, &meta, rustix::process::geteuid().as_raw())?;
    // One byte more than allowed, to notice a file that is too long.
    let limit = MAX_SECRET_KEY_FILE + 1;
    let mut bytes = Zeroizing::new(Vec::with_capacity(limit));
    file.take(limit as u64)
        .read_to_end(&mut bytes)
        .map_err(failed)?;
    Some(&bytes[..])
        .filter(|bytes| bytes.len() <= MAX_SECRET_KEY_FILE)
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
        .and_then(|text| SecretKey::parse(text.trim()).ok())
        .ok_or_else(|| CoreError::BadSecretKeyFile(path.display().to_string()))
}

fn hash_secret_key(secret_key: &SecretKey) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(Sha256::digest(secret_key.to_display().as_bytes()).into())
}

/// Takes an exclusive lock on the data directory, released on drop.
fn lock_dir(root: &Path) -> Result<File, CoreError> {
    let dir = File::open(root).map_err(|error| io_error(&error, root))?;
    match dir.try_lock() {
        Ok(()) => Ok(dir),
        Err(TryLockError::WouldBlock) => Err(CoreError::Busy),
        Err(TryLockError::Error(error)) => Err(io_error(&error, root)),
    }
}

/// Whether anything, a dangling symlink included, is at `path`.
fn exists(path: &Path) -> Result<bool, CoreError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(io_error(&error, path)),
    }
}

/// Refuses to initialize over an existing database, its journal files or a
/// Secret Key file. Removes nothing.
fn refuse_existing(db_path: &Path, sk_path: &Path) -> Result<(), CoreError> {
    if exists(db_path)? {
        return Err(match open_database(db_path) {
            // Not a vault that can be used.
            Err(
                error @ (CoreError::IncompleteInit(_)
                | CoreError::Integrity(_)
                | CoreError::UnsupportedVersion),
            ) => error,
            _ => CoreError::Io(format!("{} already exists", db_path.display())),
        });
    }
    // The side files may hold changes of a database that was moved away, and
    // SQLite would replay them into a new one of the same name.
    let sides = SIDE_SUFFIXES.map(|suffix| with_suffix(db_path, suffix));
    for left in sides.iter().map(PathBuf::as_path).chain([sk_path]) {
        if exists(left)? {
            return Err(CoreError::IncompleteInit(format!(
                "{} exists but there is no vault.db. If you had a vault here, \
                 it may have been moved or lost: look for a backup of the data \
                 directory first. If an earlier mpass init did not finish, move \
                 the file to another folder and run mpass init again.",
                left.display()
            )));
        }
    }
    Ok(())
}

/// Removes the temporary databases of crashed `init` runs, best effort. Call
/// with the directory locked and after [`refuse_existing`].
///
/// Only files that are certainly ours are touched: the exact name `init`
/// gives, a regular file of this user with one link and mode 0600.
fn remove_stale(root: &Path) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    let euid = rustix::process::geteuid().as_raw();
    for entry in entries.flatten() {
        let path = entry.path();
        let ours = entry.file_name().to_str().is_some_and(is_temp_name)
            && fs::symlink_metadata(&path).is_ok_and(|meta| {
                meta.mode() & 0o7777 == 0o600 && check_private_file(&path, &meta, euid).is_ok()
            });
        if ours {
            let _ = fs::remove_file(&path);
        }
    }
}

/// `vault.db.init-` and an id, then nothing or a SQLite side file suffix.
fn is_temp_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix(TEMP_PREFIX) else {
        return false;
    };
    let id = SIDE_SUFFIXES
        .iter()
        .find_map(|suffix| rest.strip_suffix(suffix))
        .unwrap_or(rest);
    Id::parse_hex(id).is_ok_and(|parsed| parsed.to_string() == id)
}

/// Device and inode: which file it is, whatever its name.
type FileId = (u64, u64);

fn file_id(meta: &Metadata) -> FileId {
    (meta.dev(), meta.ino())
}

/// Removes `path` if it still is the file `id`. Returns whether it was.
fn remove_own(path: &Path, id: Option<FileId>) -> bool {
    let own = id.is_some() && fs::symlink_metadata(path).ok().as_ref().map(file_id) == id;
    if own {
        let _ = fs::remove_file(path);
    }
    own
}

/// The files `init` has created so far, to undo on failure.
#[derive(Default)]
struct Created {
    secret_key: Option<FileId>,
    db: Option<FileId>,
}

impl Created {
    /// Removes what was created, best effort: the first error is the one
    /// reported. `vault.db` and `secret-key` are removed only if they are the
    /// very files this `init` made.
    fn undo(&self, temp_path: &Path, db_path: &Path, sk_path: &Path) {
        // The database goes first: should this be cut short too, it never
        // stays behind without its Secret Key. It must also be identified
        // while the temporary file still holds its inode, which an unrelated
        // `vault.db` could otherwise be given.
        if remove_own(db_path, self.db) {
            for suffix in SIDE_SUFFIXES {
                let _ = fs::remove_file(with_suffix(db_path, suffix));
            }
            if let Some(root) = db_path.parent() {
                let _ = sync_dir(root);
            }
        }
        let _ = fs::remove_file(temp_path);
        for suffix in SIDE_SUFFIXES {
            let _ = fs::remove_file(with_suffix(temp_path, suffix));
        }
        remove_own(sk_path, self.secret_key);
    }
}

/// The steps of `init` that create files. Returns the finished database, open
/// under its final name.
fn build(
    me: &Me<'_>,
    account: &AccountRow,
    secret_key: &SecretKey,
    temp_path: &Path,
    dir: &mut DataDir,
    created: &mut Created,
) -> Result<Store, CoreError> {
    let mut store = Store::create(temp_path)?;
    fault(InitStage::StoreCreated)?;
    store.tx(|tx| tx.put_account(account))?;
    fault(InitStage::AccountStored)?;
    create_vault_in(&mut store, me, &mut KeyCache::default(), DEFAULT_VAULT)?;
    fault(InitStage::VaultCreated)?;
    store.close()?;
    // Everything must be in the main file now: only it gets the final name.
    for suffix in ["-wal", "-shm"] {
        let side = with_suffix(temp_path, suffix);
        match fs::symlink_metadata(&side) {
            Ok(meta) if suffix == "-wal" && meta.len() > 0 => {
                return Err(CoreError::Io(format!(
                    "{} was not checkpointed",
                    side.display()
                )));
            }
            Ok(_) => fs::remove_file(&side).map_err(|error| io_error(&error, &side))?,
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(io_error(&error, &side)),
        }
    }
    fault(InitStage::StoreClosed)?;

    created.secret_key = Some(write_secret_key(&dir.secret_key_path(), secret_key)?);
    fault(InitStage::SecretKeyWritten)?;
    // On disk before `vault.db` appears: a database without its Secret Key
    // could never be unlocked.
    sync_dir(&dir.root)?;
    fault(InitStage::SecretKeySynced)?;

    let meta = fs::symlink_metadata(temp_path).map_err(|error| io_error(&error, temp_path))?;
    created.db = Some(file_id(&meta));
    rename_new(temp_path, &dir.db_path())?;
    fault(InitStage::Renamed)?;
    sync_dir(&dir.root)?;
    fault(InitStage::RenameSynced)?;
    dir.check_permissions()?;
    fault(InitStage::PermissionsChecked)?;
    let store = Store::open(&dir.db_path())?;
    fault(InitStage::Reopened)?;
    Ok(store)
}

/// Renames `from` to `to` in one step, failing if `to` exists.
fn rename_new(from: &Path, to: &Path) -> Result<(), CoreError> {
    renameat_with(CWD, from, CWD, to, RenameFlags::NOREPLACE).map_err(|error| match error {
        Errno::INVAL | Errno::NOSYS | Errno::NOTSUP => CoreError::Io(format!(
            "the file system of {} cannot rename without overwriting: \
             use another data directory",
            to.display()
        )),
        error => io_error(&error.into(), to),
    })
}

/// Writes the Secret Key's display form and a newline to a new file with mode
/// 0600, and flushes it to disk. Returns which file it made.
fn write_secret_key(path: &Path, secret_key: &SecretKey) -> Result<FileId, CoreError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|error| io_error(&error, path))?;
    let written = (|| {
        // The umask can only remove bits; this makes the mode exact.
        file.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
        let mut text = Zeroizing::new(String::with_capacity(40));
        text.push_str(&secret_key.to_display());
        text.push('\n');
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        file.metadata()
    })();
    match written {
        Ok(meta) => Ok(file_id(&meta)),
        Err(error) => {
            // `create_new` made this file, so it is ours to remove.
            let _ = fs::remove_file(path);
            Err(io_error(&error, path))
        }
    }
}

/// Flushes the directory entries (the new names) to disk.
fn sync_dir(dir: &Path) -> Result<(), CoreError> {
    #[cfg(test)]
    HOOKS.with_borrow_mut(|hooks| {
        let there = |name| dir.join(name).exists();
        hooks.syncs.push((there("secret-key"), there("vault.db")));
    });
    File::open(dir)
        .and_then(|dir| dir.sync_all())
        .map_err(|error| io_error(&error, dir))
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::*;

    pub(super) fn write_private(path: &Path, bytes: &[u8]) {
        fs::write(path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn pw(s: &str) -> SecretString {
        SecretString::from(s.to_owned())
    }

    /// An existing, empty data directory.
    fn data_dir() -> (tempfile::TempDir, DataDir) {
        let tmp = tempfile::tempdir().unwrap();
        let mut dir = DataDir {
            root: tmp.path().join("data"),
        };
        dir.create_secure().unwrap();
        (tmp, dir)
    }

    fn init(dir: &DataDir) -> Result<Session, CoreError> {
        Session::init(dir, &pw("password"), KdfParams::MINIMUM).map(|(session, _)| session)
    }

    fn init_with(dir: &DataDir, hooks: Hooks) -> Result<Session, CoreError> {
        HOOKS.set(hooks);
        let result = init(dir);
        HOOKS.with_borrow_mut(|hooks| {
            hooks.fail_at = None;
            hooks.plant_at = None;
        });
        result
    }

    fn names(dir: &DataDir) -> Vec<String> {
        let mut names: Vec<_> = fs::read_dir(&dir.root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn init_failure_leaves_no_vault_db() {
        for stage in [
            InitStage::StoreCreated,
            InitStage::AccountStored,
            InitStage::VaultCreated,
            InitStage::StoreClosed,
            InitStage::SecretKeyWritten,
            InitStage::SecretKeySynced,
            InitStage::Renamed,
            InitStage::RenameSynced,
            InitStage::PermissionsChecked,
            InitStage::Reopened,
        ] {
            let (_tmp, dir) = data_dir();
            let failed = init_with(
                &dir,
                Hooks {
                    fail_at: Some(stage),
                    ..Hooks::default()
                },
            );
            assert_eq!(
                failed.err(),
                Some(CoreError::Io("injected failure".to_owned())),
                "{stage:?}"
            );
            assert!(names(&dir).is_empty(), "{stage:?} left {:?}", names(&dir));

            // And a later init succeeds.
            let id = init(&dir).unwrap().account_id;
            let session = Session::unlock(&dir, &pw("password")).unwrap();
            assert_eq!(session.account_id, id);
        }
    }

    #[test]
    fn init_never_touches_files_that_appear_meanwhile() {
        // Someone else's file takes the name just before init uses it.
        for (stage, name) in [
            (InitStage::StoreClosed, "secret-key"),
            (InitStage::SecretKeySynced, "vault.db"),
        ] {
            let (_tmp, dir) = data_dir();
            let path = dir.root.join(name);
            let hooks = Hooks {
                plant_at: Some((stage, path.clone())),
                ..Hooks::default()
            };
            let failed = init_with(&dir, hooks);
            assert!(matches!(failed, Err(CoreError::Io(_))), "{name}");
            assert_eq!(fs::read(&path).unwrap(), b"planted");
            assert_eq!(names(&dir), [name]);
        }
    }

    #[test]
    fn undo_spares_files_that_replaced_ours() {
        let (_tmp, dir) = data_dir();
        let (db, sk) = (dir.db_path(), dir.secret_key_path());
        let ids = [&db, &sk].map(|path| {
            write_private(path, b"ours");
            Some(file_id(&fs::symlink_metadata(path).unwrap()))
        });
        let created = Created {
            db: ids[0],
            secret_key: ids[1],
        };
        // Made before ours are gone, so that no inode is reused.
        for path in [&db, &sk] {
            let other = with_suffix(path, ".new");
            write_private(&other, b"theirs");
            fs::rename(&other, path).unwrap();
        }
        created.undo(&dir.root.join("none"), &db, &sk);
        assert_eq!(fs::read(&db).unwrap(), b"theirs");
        assert_eq!(fs::read(&sk).unwrap(), b"theirs");
    }

    #[test]
    fn secret_key_is_flushed_before_the_database_appears() {
        let (_tmp, dir) = data_dir();
        init_with(&dir, Hooks::default()).unwrap();
        let syncs = HOOKS.with_borrow(|hooks| hooks.syncs.clone());
        assert_eq!(syncs, [(true, false), (true, true)]);
    }

    fn temp_name(id: u8) -> String {
        format!("{TEMP_PREFIX}{}", Id([id; 16]))
    }

    #[test]
    fn init_removes_only_its_own_stale_files() {
        let (_tmp, dir) = data_dir();
        let at = |name: &str| dir.root.join(name);
        for suffix in ["", "-wal", "-shm", "-journal"] {
            write_private(&at(&(temp_name(1) + suffix)), b"stale");
        }

        // Not provably ours, each for one reason.
        let open = temp_name(2);
        write_private(&at(&open), b"mode");
        fs::set_permissions(at(&open), fs::Permissions::from_mode(0o644)).unwrap();
        let odd = temp_name(3);
        write_private(&at(&odd), b"mode");
        fs::set_permissions(at(&odd), fs::Permissions::from_mode(0o700)).unwrap();
        let link = temp_name(4);
        symlink(at("target"), at(&link)).unwrap();
        write_private(&at("target"), b"target");
        let folder = temp_name(5);
        fs::create_dir(at(&folder)).unwrap();
        let linked = temp_name(6);
        write_private(&at(&linked), b"two names");
        fs::hard_link(at(&linked), at("other-name")).unwrap();
        let named = format!("{TEMP_PREFIX}backup");
        write_private(&at(&named), b"name");
        let upper = format!("{TEMP_PREFIX}{}", "AB".repeat(16));
        write_private(&at(&upper), b"name");

        drop(init(&dir).unwrap());
        let mut expected = vec![
            open,
            odd,
            link,
            folder,
            linked,
            named,
            upper,
            "target".into(),
            "other-name".into(),
            "secret-key".into(),
            "vault.db".into(),
        ];
        expected.sort();
        assert_eq!(names(&dir), expected);
    }

    #[test]
    fn refused_init_removes_nothing() {
        // An existing vault, one whose database was moved away, and one whose
        // journal stayed behind.
        for removed in [&[][..], &["vault.db"], &["vault.db", "secret-key"]] {
            let (_tmp, dir) = data_dir();
            drop(init(&dir).unwrap());
            for name in removed {
                fs::remove_file(dir.root.join(name)).unwrap();
            }
            if removed.len() == 2 {
                write_private(&dir.root.join("vault.db-wal"), b"changes");
            }
            write_private(&dir.root.join(temp_name(1)), b"stale");
            let contents = || -> Vec<_> {
                names(&dir)
                    .into_iter()
                    .map(|name| (fs::read(dir.root.join(&name)).unwrap(), name))
                    .collect()
            };
            let before = contents();
            let error = init(&dir).unwrap_err();
            if removed.is_empty() {
                assert!(matches!(error, CoreError::Io(_)), "{removed:?}");
            } else {
                assert!(matches!(error, CoreError::IncompleteInit(_)), "{removed:?}");
            }
            assert_eq!(contents(), before, "{removed:?}");
        }
    }

    #[test]
    fn concurrent_init_is_busy_and_removes_nothing() {
        let (_tmp, dir) = data_dir();
        let running = temp_name(1);
        write_private(&dir.root.join(&running), b"in use");
        let lock = lock_dir(&dir.root).unwrap();
        assert_eq!(init(&dir).err(), Some(CoreError::Busy));
        assert_eq!(names(&dir), [running]);
        drop(lock);
        init(&dir).unwrap();
    }

    #[test]
    fn change_password_fails_unchanged_if_locked_before_the_commit() {
        let (_tmp, dir) = data_dir();
        let mut session = init(&dir).unwrap();

        // Another writer takes the lock while the new key is being derived.
        let lock = std::rc::Rc::new(std::cell::RefCell::new(None));
        let (held, path) = (lock.clone(), dir.db_path());
        HOOKS.with_borrow_mut(|hooks| {
            hooks.before_password_commit = Some(Box::new(move || {
                let other = rusqlite::Connection::open(path).unwrap();
                other.execute_batch("BEGIN IMMEDIATE").unwrap();
                *held.borrow_mut() = Some(other);
            }));
        });
        let result = session.change_password(&pw("password"), &pw("new password"));
        assert!(lock.borrow_mut().take().is_some(), "the hook did not run");
        assert_eq!(result, Err(CoreError::Busy));

        drop(session);
        Session::unlock(&dir, &pw("password")).unwrap();
        assert_eq!(
            Session::unlock(&dir, &pw("new password")).err(),
            Some(CoreError::Crypto)
        );
    }

    /// No damage: the user only has to find out which password is valid.
    #[test]
    fn change_password_after_another_one_is_changed() {
        let change = |session: &mut Session, new: &str| {
            session.change_password(&pw("password"), &pw(new)).map(drop)
        };
        // Before the call.
        let (_tmp, dir) = data_dir();
        let mut session = init(&dir).unwrap();
        let mut other = Session::unlock(&dir, &pw("password")).unwrap();
        change(&mut other, "theirs").unwrap();
        assert_eq!(change(&mut session, "ours"), Err(CoreError::Changed));
        Session::unlock(&dir, &pw("theirs")).unwrap();

        // While the new key is being derived.
        let (_tmp, dir) = data_dir();
        let mut session = init(&dir).unwrap();
        let mut other = Session::unlock(&dir, &pw("password")).unwrap();
        HOOKS.with_borrow_mut(|hooks| {
            hooks.before_password_commit = Some(Box::new(move || {
                // Runs the hook too, but it has been taken.
                change(&mut other, "theirs").unwrap();
            }));
        });
        assert_eq!(change(&mut session, "ours"), Err(CoreError::Changed));
        Session::unlock(&dir, &pw("theirs")).unwrap();
    }

    /// What no password change does is not reported as one.
    #[test]
    fn change_password_refuses_a_replaced_account() {
        let (_tmp, dir) = data_dir();
        let mut session = init(&dir).unwrap();
        let conn = rusqlite::Connection::open(dir.db_path()).unwrap();
        conn.execute("UPDATE account SET x25519_pub = zeroblob(32)", [])
            .unwrap();
        let result = session.change_password(&pw("password"), &pw("new password"));
        assert!(matches!(result, Err(CoreError::Integrity(_))), "{result:?}");
    }

    /// A wrong old password is not a change by someone else.
    #[test]
    fn change_password_with_a_wrong_old_one_is_crypto() {
        let (_tmp, dir) = data_dir();
        let mut session = init(&dir).unwrap();
        let result = session.change_password(&pw("wrong"), &pw("new password"));
        assert_eq!(result, Err(CoreError::Crypto));
    }
}
