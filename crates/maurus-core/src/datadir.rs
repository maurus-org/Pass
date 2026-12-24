//! The data directory and the permissions it must have.
//!
//! The directory is private to its owner (0700) and so is every file in it
//! (0600), with no second hard link. [`DataDir::check_permissions`] refuses
//! anything looser and never repairs it: a file that was readable by others may
//! already have been read, so the user has to know.
//!
//! Every directory above must be one that only root and the user can rearrange:
//! owned by one of them, and writable by group or others only if sticky.
//! Otherwise someone else could swap the data directory between the check and
//! the use of a path. POSIX ACLs are not looked at.

use std::ffi::OsString;
use std::fs::{self, DirBuilder, Metadata};
use std::io::ErrorKind;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};

use rustix::fs::{Access, access};
use rustix::io::Errno;

use crate::CoreError;
use crate::store::io_error;

const DB_FILE: &str = "vault.db";
const SECRET_KEY_FILE: &str = "secret-key";
/// The files checked, where they exist.
const PRIVATE_FILES: [&str; 5] = [
    DB_FILE,
    "vault.db-journal",
    "vault.db-wal",
    "vault.db-shm",
    SECRET_KEY_FILE,
];
/// Directory name under the XDG data home.
const APP_DIR: &str = "maurus-pass";

/// Where the database and the Secret Key file live.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataDir {
    /// The directory itself.
    pub root: PathBuf,
}

impl DataDir {
    /// The data directory named by the environment: `MPASS_DATA_DIR`, else
    /// `$XDG_DATA_HOME/maurus-pass`, else `$HOME/.local/share/maurus-pass`.
    /// An empty variable counts as unset. Nothing is created or checked.
    ///
    /// # Errors
    /// [`CoreError::InvalidInput`] if the variable that applies holds a
    /// relative path, or if none of the three is set.
    pub fn resolve() -> Result<DataDir, CoreError> {
        let var = |name| std::env::var_os(name);
        Self::resolve_from(var("MPASS_DATA_DIR"), var("XDG_DATA_HOME"), var("HOME"))
    }

    /// [`DataDir::resolve`] on the values of the three variables.
    fn resolve_from(
        mpass: Option<OsString>,
        xdg: Option<OsString>,
        home: Option<OsString>,
    ) -> Result<DataDir, CoreError> {
        let set = |value: Option<OsString>| value.filter(|v| !v.is_empty()).map(PathBuf::from);
        let absolute = |path: PathBuf, message| {
            if path.is_absolute() {
                Ok(path)
            } else {
                Err(CoreError::InvalidInput(message))
            }
        };

        let root = if let Some(path) = set(mpass) {
            absolute(path, "MPASS_DATA_DIR must be an absolute path")?
        } else if let Some(path) = set(xdg) {
            absolute(path, "XDG_DATA_HOME must be an absolute path")?.join(APP_DIR)
        } else if let Some(path) = set(home) {
            absolute(path, "HOME must be an absolute path")?
                .join(".local/share")
                .join(APP_DIR)
        } else {
            return Err(CoreError::InvalidInput(
                "no data directory: set HOME or MPASS_DATA_DIR",
            ));
        };
        Ok(DataDir {
            root: normalize(&root),
        })
    }

    /// Creates the directory, and any missing parent, with mode 0700, then
    /// runs [`DataDir::check_permissions`], which makes [`DataDir::root`]
    /// canonical. Nothing is created below a directory that another user
    /// could rearrange. An existing directory is left as it is.
    ///
    /// # Errors
    /// [`CoreError::Io`] if it cannot be created or is not secure.
    pub fn create_secure(&mut self) -> Result<(), CoreError> {
        let root = normalize(&self.root);
        let euid = rustix::process::geteuid().as_raw();

        // The missing components, deepest first, and what exists above them.
        let mut missing = Vec::new();
        let mut existing = root.as_path();
        loop {
            match fs::symlink_metadata(existing) {
                Ok(_) => break,
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(error) => return Err(io_error(&error, existing)),
            }
            let name = existing
                .file_name()
                .ok_or_else(|| CoreError::Io(format!("cannot create {}", root.display())))?;
            missing.push(name);
            existing = match existing.parent() {
                Some(parent) if !parent.as_os_str().is_empty() => parent,
                _ => Path::new("."),
            };
        }

        if !missing.is_empty() {
            let mut current =
                fs::canonicalize(existing).map_err(|error| io_error(&error, existing))?;
            check_ancestors(&current, euid)?;
            while let Some(name) = missing.pop() {
                current.push(name);
                match DirBuilder::new().mode(0o700).create(&current) {
                    Err(error) if error.kind() != ErrorKind::AlreadyExists => {
                        return Err(io_error(&error, &current));
                    }
                    _ => {}
                }
                // Someone else may have got there first. The last component
                // is checked, more strictly, below.
                if !missing.is_empty() {
                    check_trusted_dir(&current, euid)?;
                }
            }
        }
        self.check_permissions()
    }

    /// Checks that the directory is a real directory, and that `vault.db`, its
    /// journal and WAL files and `secret-key`, where present, are regular files
    /// with one hard link. All must belong to the current user and give group
    /// and others no access, and the directories above must be trustworthy
    /// (see the module documentation).
    ///
    /// On success [`DataDir::root`] is replaced by the canonical path that was
    /// checked. Run this before opening anything in the directory, and take
    /// paths from this value afterwards.
    ///
    /// # Errors
    /// [`CoreError::NotFound`] if the directory does not exist, else
    /// [`CoreError::Io`] with the path and how to fix it.
    pub fn check_permissions(&mut self) -> Result<(), CoreError> {
        // A trailing slash would make the check follow a symlink.
        let root = normalize(&self.root);
        let euid = rustix::process::geteuid().as_raw();

        let meta = fs::symlink_metadata(&root).map_err(|error| match error.kind() {
            ErrorKind::NotFound => CoreError::NotFound,
            _ => io_error(&error, &root),
        })?;
        if meta.is_symlink() {
            return Err(CoreError::Io(format!(
                "{} is a symbolic link: use the real directory",
                root.display()
            )));
        }
        if !meta.is_dir() {
            return Err(CoreError::Io(format!(
                "{} is not a directory",
                root.display()
            )));
        }
        // Before the directories above, which then belong to that user too, as
        // with `sudo mpass`.
        check_owner(&root, &meta, euid)?;
        let root = fs::canonicalize(&root).map_err(|error| io_error(&error, &root))?;
        if let Some(parent) = root.parent() {
            check_ancestors(parent, euid)?;
        }
        let meta = fs::symlink_metadata(&root).map_err(|error| io_error(&error, &root))?;
        check_private(&root, &meta, euid, "700")?;

        for name in PRIVATE_FILES {
            let path = root.join(name);
            let meta = match fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                Err(error) if error.kind() == ErrorKind::NotFound => continue,
                Err(error) => return Err(io_error(&error, &path)),
            };
            check_private_file(&path, &meta, euid)?;
        }
        self.root = root;
        Ok(())
    }

    /// Whether [`DataDir::create_secure`] could make the directory, or, if there
    /// is one, whether files can be made in it. Only looks, so that nobody chooses
    /// a password in vain.
    ///
    /// # Errors
    /// [`CoreError::ReadOnly`] if not.
    pub fn check_writable(&self) -> Result<(), CoreError> {
        let root = normalize(&self.root);
        // Whatever else is wrong is for `create_secure` to tell.
        let existing = root.ancestors().find(|dir| fs::metadata(dir).is_ok());
        match existing.map(|dir| access(dir, Access::WRITE_OK | Access::EXEC_OK)) {
            Some(Err(Errno::ROFS | Errno::ACCESS | Errno::PERM)) => Err(CoreError::ReadOnly),
            _ => Ok(()),
        }
    }

    /// The database file.
    #[must_use]
    pub fn db_path(&self) -> PathBuf {
        self.root.join(DB_FILE)
    }

    /// The Secret Key file.
    #[must_use]
    pub fn secret_key_path(&self) -> PathBuf {
        self.root.join(SECRET_KEY_FILE)
    }
}

/// Drops trailing slashes and `.` components.
fn normalize(path: &Path) -> PathBuf {
    path.components().collect()
}

/// [`check_trusted_dir`] on `dir` and everything above it. `dir` must be
/// canonical.
fn check_ancestors(dir: &Path, euid: u32) -> Result<(), CoreError> {
    dir.ancestors()
        .try_for_each(|ancestor| check_trusted_dir(ancestor, euid))
}

/// A real directory whose entries only root and `euid` can replace.
fn check_trusted_dir(path: &Path, euid: u32) -> Result<(), CoreError> {
    let meta = fs::symlink_metadata(path).map_err(|error| io_error(&error, path))?;
    let shown = path.display();
    if !meta.is_dir() {
        return Err(CoreError::Io(format!("{shown} is not a directory")));
    }
    if !trusted_owner(meta.uid(), euid) {
        return Err(CoreError::Io(format!(
            "{shown} belongs to another user: run mpass as that user, or use another data \
             directory"
        )));
    }
    if others_can_rename(meta.mode()) {
        return Err(CoreError::Io(format!(
            "other users can change {shown}: run chmod go-w {shown}, \
             or move the data directory"
        )));
    }
    Ok(())
}

fn trusted_owner(uid: u32, euid: u32) -> bool {
    uid == 0 || uid == euid
}

/// Writable by group or others, without the sticky bit.
fn others_can_rename(mode: u32) -> bool {
    mode & 0o022 != 0 && mode & 0o1000 == 0
}

/// A regular file, private to `euid`, with no other name.
pub(crate) fn check_private_file(path: &Path, meta: &Metadata, euid: u32) -> Result<(), CoreError> {
    if !meta.is_file() {
        return Err(CoreError::Io(format!(
            "{} is not a regular file: move it away",
            path.display()
        )));
    }
    check_private(path, meta, euid, "600")?;
    if meta.nlink() != 1 {
        return Err(CoreError::Io(format!(
            "{} has another hard link: replace it with a copy",
            path.display()
        )));
    }
    Ok(())
}

/// Never advises to give anything to root: who runs mpass as root by mistake
/// would lock out the owner.
fn check_owner(path: &Path, meta: &Metadata, euid: u32) -> Result<(), CoreError> {
    if meta.uid() == euid {
        return Ok(());
    }
    let shown = path.display();
    Err(CoreError::Io(if meta.is_dir() || euid == 0 {
        format!("{shown} belongs to another user: run mpass as its owner")
    } else {
        // In a directory of this user, as after restoring a backup as root.
        format!("{shown} belongs to another user: as root, run chown {euid} {shown}")
    }))
}

/// Owned by `euid`, with no group or other permission bits.
fn check_private(path: &Path, meta: &Metadata, euid: u32, fix: &str) -> Result<(), CoreError> {
    let shown = path.display();
    check_owner(path, meta, euid)?;
    if meta.mode() & 0o077 != 0 {
        return Err(CoreError::Io(format!(
            "permissions too open on {shown}: run chmod {fix} {shown}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::*;
    use crate::Store;

    /// A secure data directory with a database in it.
    fn set_up() -> (tempfile::TempDir, DataDir) {
        let tmp = tempfile::tempdir().unwrap();
        let mut dir = DataDir {
            root: tmp.path().join("data"),
        };
        dir.create_secure().unwrap();
        drop(Store::create(&dir.db_path()).unwrap());
        (tmp, dir)
    }

    fn chmod(path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn mode(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777
    }

    fn io_message(result: Result<(), CoreError>) -> String {
        match result {
            Err(CoreError::Io(message)) => message,
            other => panic!("expected an Io error, got {other:?}"),
        }
    }

    #[test]
    fn create_sets_0600_and_dir_0700() {
        let (_tmp, mut dir) = set_up();
        assert_eq!(mode(&dir.root), 0o700);
        assert_eq!(mode(&dir.db_path()), 0o600);
        dir.check_permissions().unwrap();
        // While a connection is open, the WAL files exist and are private too.
        let _store = Store::open(&dir.db_path()).unwrap();
        for name in ["vault.db-wal", "vault.db-shm"] {
            assert_eq!(mode(&dir.root.join(name)), 0o600, "{name}");
        }
        dir.check_permissions().unwrap();
    }

    #[test]
    fn check_permissions_rejects_0644_db() {
        let (_tmp, mut dir) = set_up();
        chmod(&dir.db_path(), 0o644);
        let message = io_message(dir.check_permissions());
        let hint = format!("run chmod 600 {}", dir.db_path().display());
        assert!(message.contains(&hint), "{message}");
        assert_eq!(mode(&dir.db_path()), 0o644, "checking must not repair");
    }

    #[test]
    fn check_permissions_rejects_loose_side_files() {
        for name in [
            "vault.db-journal",
            "vault.db-wal",
            "vault.db-shm",
            "secret-key",
        ] {
            let (_tmp, mut dir) = set_up();
            let path = dir.root.join(name);
            fs::write(&path, b"x").unwrap();
            chmod(&path, 0o640);
            assert!(io_message(dir.check_permissions()).contains(name));
        }
    }

    #[test]
    fn check_permissions_rejects_0755_dir() {
        let (_tmp, mut dir) = set_up();
        chmod(&dir.root, 0o755);
        let message = io_message(dir.check_permissions());
        let hint = format!("run chmod 700 {}", dir.root.display());
        assert!(message.contains(&hint), "{message}");
        // Creating does not silently tighten an existing directory either.
        assert!(io_message(dir.create_secure()).contains(&hint));
        assert_eq!(mode(&dir.root), 0o755);
    }

    #[test]
    fn check_permissions_rejects_symlinked_dir() {
        let (tmp, dir) = set_up();
        let link = tmp.path().join("link");
        symlink(&dir.root, &link).unwrap();
        // A trailing slash would make lstat follow the link.
        for root in [link.clone(), link.join(""), link.join(".")] {
            let mut linked = DataDir { root };
            assert!(io_message(linked.check_permissions()).contains("symbolic link"));
        }
    }

    #[test]
    fn check_permissions_rejects_symlinked_db() {
        let (tmp, mut dir) = set_up();
        for name in ["vault.db", "secret-key"] {
            let path = dir.root.join(name);
            let elsewhere = tmp.path().join(format!("moved-{name}"));
            if path.exists() {
                fs::rename(&path, &elsewhere).unwrap();
            } else {
                fs::write(&elsewhere, b"x").unwrap();
                chmod(&elsewhere, 0o600);
            }
            symlink(&elsewhere, &path).unwrap();
            assert!(io_message(dir.check_permissions()).contains("regular file"));
            fs::remove_file(&path).unwrap();
        }
    }

    #[test]
    fn check_permissions_rejects_hardlinked_files() {
        for name in PRIVATE_FILES {
            let (tmp, mut dir) = set_up();
            let path = dir.root.join(name);
            if !path.exists() {
                fs::write(&path, b"x").unwrap();
                chmod(&path, 0o600);
            }
            fs::hard_link(&path, tmp.path().join("second-name")).unwrap();
            let message = io_message(dir.check_permissions());
            assert!(message.contains("hard link"), "{name}: {message}");
        }
    }

    #[test]
    fn check_permissions_rejects_group_writable_ancestor() {
        for loose in [0o775, 0o757] {
            let (tmp, mut dir) = set_up();
            chmod(tmp.path(), loose);
            let named = format!("chmod go-w {}", tmp.path().display());
            let message = io_message(dir.check_permissions());
            assert!(message.contains(&named), "{message}");

            // Nothing is created below it either.
            let mut new = DataDir {
                root: tmp.path().join("a/b"),
            };
            assert!(io_message(new.create_secure()).contains(&named));
            assert!(!tmp.path().join("a").exists());
            chmod(tmp.path(), 0o700);
        }
    }

    #[test]
    fn check_permissions_accepts_sticky_world_writable_ancestor() {
        let (tmp, mut dir) = set_up();
        chmod(tmp.path(), 0o1777);
        dir.check_permissions().unwrap();
        chmod(tmp.path(), 0o700);
    }

    #[test]
    fn ancestor_rules() {
        assert!(trusted_owner(0, 1000));
        assert!(trusted_owner(1000, 1000));
        assert!(!trusted_owner(1001, 1000));
        assert!(others_can_rename(0o40775));
        assert!(others_can_rename(0o40702));
        assert!(!others_can_rename(0o40755));
        assert!(!others_can_rename(0o41777));
    }

    #[test]
    fn checking_makes_the_root_canonical() {
        let (tmp, dir) = set_up();
        symlink(tmp.path(), tmp.path().join("alias")).unwrap();
        let mut aliased = DataDir {
            root: tmp.path().join("alias/data"),
        };
        aliased.check_permissions().unwrap();
        assert_eq!(aliased.root, fs::canonicalize(&dir.root).unwrap());
    }

    #[test]
    fn create_secure_makes_private_parents() {
        let tmp = tempfile::tempdir().unwrap();
        let mut dir = DataDir {
            root: tmp.path().join("a/b/c"),
        };
        dir.create_secure().unwrap();
        for path in ["a", "a/b", "a/b/c"] {
            assert_eq!(mode(&tmp.path().join(path)), 0o700, "{path}");
        }
    }

    #[test]
    fn check_permissions_of_a_missing_dir_is_not_found() {
        let tmp = tempfile::tempdir().unwrap();
        let mut dir = DataDir {
            root: tmp.path().join("absent"),
        };
        assert_eq!(dir.check_permissions(), Err(CoreError::NotFound));
    }

    #[test]
    fn rejects_files_of_another_user() {
        let (_tmp, dir) = set_up();
        let meta = fs::symlink_metadata(dir.db_path()).unwrap();
        let other = meta.uid().wrapping_add(1);
        let message = io_message(check_private(&dir.db_path(), &meta, other, "600"));
        assert!(message.contains("belongs to another user"), "{message}");
        assert!(message.contains(&format!("chown {other} ")), "{message}");
    }

    /// As when a user types `sudo mpass`: nothing may be given to root.
    #[test]
    fn root_is_told_to_run_as_the_owner() {
        let (tmp, dir) = set_up();
        for path in [dir.root.clone(), dir.db_path()] {
            let meta = fs::symlink_metadata(&path).unwrap();
            for euid in [0, meta.uid().wrapping_add(1)] {
                if euid == meta.uid() || (euid != 0 && !meta.is_dir()) {
                    continue;
                }
                let message = io_message(check_owner(&path, &meta, euid));
                assert!(message.ends_with("run mpass as its owner"), "{message}");
            }
        }
        if !rustix::process::geteuid().is_root() {
            return;
        }
        // The directory above belongs to that user too, but is not the point.
        for path in [tmp.path(), &dir.root] {
            std::os::unix::fs::chown(path, Some(65534), None).unwrap();
        }
        let expected = format!(
            "{} belongs to another user: run mpass as its owner",
            dir.root.display()
        );
        assert_eq!(io_message(dir.clone().check_permissions()), expected);
        assert_eq!(io_message(dir.clone().create_secure()), expected);
    }

    fn resolve(
        mpass: Option<&str>,
        xdg: Option<&str>,
        home: Option<&str>,
    ) -> Result<PathBuf, CoreError> {
        let own = |value: Option<&str>| value.map(OsString::from);
        DataDir::resolve_from(own(mpass), own(xdg), own(home)).map(|dir| dir.root)
    }

    #[test]
    fn resolve_follows_precedence() {
        let path = |p: &str| Ok(PathBuf::from(p));
        assert_eq!(resolve(Some("/m/"), Some("/x"), Some("/h")), path("/m"));
        assert_eq!(
            resolve(None, Some("/x"), Some("/h")),
            path("/x/maurus-pass")
        );
        assert_eq!(
            resolve(Some(""), Some(""), Some("/h")),
            path("/h/.local/share/maurus-pass")
        );
    }

    #[test]
    fn resolve_rejects_relative_paths() {
        for (mpass, xdg, home) in [
            (Some("data"), None, Some("/h")),
            (Some("./data"), Some("/x"), Some("/h")),
            (None, Some("share"), Some("/h")),
            (None, None, Some("home")),
            (None, None, Some("")),
            (None, None, None),
        ] {
            assert!(
                matches!(resolve(mpass, xdg, home), Err(CoreError::InvalidInput(_))),
                "{mpass:?} {xdg:?} {home:?}"
            );
        }
    }
}
