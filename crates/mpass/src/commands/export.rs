//! `export`: all items in a new file.

use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use maurus_core::{
    CoreError, ExportObstacle, Session, export_encrypted, export_obstacle, export_plaintext,
};
use rustix::fs::{Access, access};

use super::item::find;
use super::{To, again, exists, name_entry, tell, tell_or_warn, unlock};
use crate::cli::ExportArgs;
use crate::error::CliError;
use crate::prompt::{prompt_line, prompt_new_password, uninterrupted};
use crate::render::{Piece, Safe, safe, short_id};

const PHRASE: &str = "I understand this file is not encrypted";

pub fn run(args: &ExportArgs) -> Result<(), CliError> {
    match (&args.encrypted, &args.plaintext) {
        (Some(path), None) => encrypted(path),
        (None, Some(path)) => plaintext(path),
        _ => Err(CliError::Usage(
            "give either --encrypted FILE or --plaintext FILE".to_owned(),
        )),
    }
}

fn encrypted(path: &Path) -> Result<(), CliError> {
    check_target(path)?;
    let mut session = unlock(To::Read)?;
    let file = seal(&mut session).map_err(nothing_written)?;
    write_new(path, &file)?;
    tell_or_warn(&[
        &"Wrote ",
        &shown(path),
        &". Only its passphrase opens it: keep that safe. `mpass import FILE` reads it back, on \
          a new computer after `mpass init`. That is then a new account; `mpass export --help` \
          tells how to make a backup that keeps this one.",
    ]);
    Ok(())
}

/// Asks for a passphrase and makes the content of the file.
fn seal(session: &mut Session) -> Result<Vec<u8>, CliError> {
    // Not after the user has thought of a passphrase.
    if let Some(obstacle) = export_obstacle(session)? {
        return Err(too_much(session, &obstacle)?);
    }
    tell(&[
        &"Choose a passphrase for the file. `mpass gen --words 6` makes a good one. Do not use a \
          master password for it: not this one, nor an earlier or later one.",
    ])?;
    again(|| {
        let passphrase = prompt_new_password(&"Export passphrase (at least 12 characters): ")?;
        export_encrypted(session, &passphrase).map_err(|error| match error {
            // The passphrase: another one can be typed.
            CoreError::InvalidInput(reason) => CliError::Usage(reason.to_owned()),
            CoreError::Changed => CliError::Conflict(
                "the master password was changed by another mpass meanwhile. Run the export again."
                    .to_owned(),
            ),
            // Only if another mpass has added to the vaults since.
            error => name_entry(error),
        })
    })
}

/// Why there can be no encrypted export, and what to do instead.
fn too_much(session: &mut Session, obstacle: &ExportObstacle) -> Result<CliError, CliError> {
    const INSTEAD: &str = "make a backup of the whole data directory instead: `mpass export \
                           --help` tells how.";
    let reason = obstacle.reason;
    Ok(CliError::Usage(match obstacle.item {
        Some(id) => {
            let label = find(session, &id.to_string())?.label.line();
            format!(
                "{}: {reason}. Change it with `mpass edit {}`, or {INSTEAD}",
                label.text(),
                short_id(&id).text()
            )
        }
        None => format!("{reason}. To save everything, {INSTEAD}"),
    }))
}

fn plaintext(path: &Path) -> Result<(), CliError> {
    check_target(path)?;
    let mut session = unlock(To::Read)?;
    let mut read = || {
        confirm_phrase()?;
        Ok(export_plaintext(&mut session)?)
    };
    let file = read().map_err(nothing_written)?;
    write_new(path, &file)?;
    tell_or_warn(&[
        &"Wrote ",
        &shown(path),
        &". It is NOT encrypted: whoever reads it has all your passwords. Delete it as soon as \
          you no longer need it.",
    ]);
    Ok(())
}

/// An error after unlocking and before the file was created.
fn nothing_written(error: CliError) -> CliError {
    let text = format!("Nothing was written. Reason: {error}");
    CliError::Told(text, Box::new(error))
}

fn confirm_phrase() -> Result<(), CliError> {
    let typed = prompt_line(
        &"The file will hold all your passwords and other secrets for anyone to read. To go on, \
          type: I understand this file is not encrypted\n> ",
    )?;
    if typed.trim() == PHRASE {
        Ok(())
    } else {
        Err(CliError::Usage("that is not the sentence".to_owned()))
    }
}

/// Refuses early what [`write_new`] would refuse after all the questions.
fn check_target(path: &Path) -> Result<(), CliError> {
    if exists(path)? {
        return Err(taken(path));
    }
    open_folder(path)?;
    let folder = folder(path);
    // For the real user, who is also the effective one: mpass is not setuid.
    access(folder, Access::WRITE_OK | Access::EXEC_OK)
        .map_err(|error| io_error(folder, &error.into()))
}

fn taken(path: &Path) -> CliError {
    CliError::Usage(format!(
        "{} already exists. Choose a new name.",
        // Line breaks in the text of this error are kept.
        shown(path).text()
    ))
}

/// The folder that is to hold `path`.
fn folder(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// Opens it, to flush it later.
fn open_folder(path: &Path) -> Result<File, CliError> {
    let folder = folder(path);
    File::open(folder)
        .and_then(|file| {
            if file.metadata()?.is_dir() {
                Ok(file)
            } else {
                Err(ErrorKind::NotADirectory.into())
            }
        })
        .map_err(|error| match error.kind() {
            ErrorKind::PermissionDenied => CliError::Io(format!(
                "{}: mpass may not read this folder, and it has to, to make sure that the file \
                 is really on the disk. Choose another folder",
                folder.display()
            )),
            _ => io_error(folder, &error),
        })
}

pub fn io_error(path: &Path, error: &io::Error) -> CliError {
    CliError::Io(format!("{}: {}", path.display(), error.kind()))
}

/// Writes `bytes` to a new file at `path`, readable only by its owner, and
/// flushes it to disk. If that fails, the file is removed again. Neither an
/// existing file nor what a symlink points to is ever written.
fn write_new(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    // Ctrl-C halfway would leave a part of the file behind.
    let written = uninterrupted(|| Ok(create(path, bytes)));
    written.map_err(nothing_written)?
}

fn create(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    let folder = open_folder(path).map_err(nothing_written)?;
    let mut file = OpenOptions::new()
        .write(true)
        // Fails if there is anything at `path`, a symlink included.
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|error| {
            nothing_written(match error.kind() {
                ErrorKind::AlreadyExists => taken(path),
                _ => io_error(path, &error),
            })
        })?;
    fill(&mut file, bytes)
        .and_then(|()| sync_folder(&folder).map_err(|error| error.kind().to_string()))
        .map_err(|reason| {
            CliError::Io(format!(
                "{}: {reason}. {}",
                path.display(),
                undo(&file, path)
            ))
        })
}

/// Fails with the reason.
fn fill(file: &mut File, bytes: &[u8]) -> Result<(), String> {
    let text = |error: io::Error| error.kind().to_string();
    let meta = file.metadata().map_err(text)?;
    if !is_private(&meta, rustix::process::geteuid().as_raw()) {
        return Err(
            "files in this folder can be read by other users, or belong to one, so it is not \
             safe there. Choose another folder"
                .to_owned(),
        );
    }
    file.write_all(bytes).map_err(text)?;
    #[cfg(test)]
    if let Some(hook) = tests::HALFWAY.take() {
        hook();
    }
    file.sync_all().map_err(text)
}

/// Whether only `user` can read the file. Its mode was asked for, but some file
/// systems, such as FAT, have none, and some name an owner of their own.
fn is_private(meta: &Metadata, user: u32) -> bool {
    meta.mode() & 0o077 == 0 && meta.uid() == user
}

/// Flushes the name of the new file to disk.
fn sync_folder(folder: &File) -> io::Result<()> {
    match folder.sync_all() {
        // Some network file systems cannot do this for a folder.
        Err(error) if error.kind() == ErrorKind::InvalidInput => Ok(()),
        done => done,
    }
}

/// Empties `file` and removes it from `path`, if it still is what is there.
/// Returns what to tell the user.
fn undo(file: &File, path: &Path) -> &'static str {
    // Should it stay after all, no secret stays in it.
    let emptied = file.set_len(0).is_ok();
    let id = |meta: Metadata| (meta.dev(), meta.ino());
    // While `file` is open, no other file can be given its inode.
    let ours = file.metadata().ok().map(id);
    let there = fs::symlink_metadata(path).ok().map(id);
    let is_there = ours.is_some() && ours == there;
    if is_there && fs::remove_file(path).is_ok() {
        return "The incomplete file was removed.";
    }
    match (is_there, emptied) {
        (true, true) => "The incomplete file could not be removed, but it is empty now: delete it.",
        (true, false) => {
            "The incomplete file could not be removed. It can hold secrets: DELETE IT."
        }
        (false, true) => {
            "The incomplete file is no longer there: something else moved it. It is empty now."
        }
        (false, false) => {
            "The incomplete file is no longer there: something else moved it. It can hold \
             secrets: FIND AND DELETE IT."
        }
    }
}

/// The path, for a message.
pub fn shown(path: &Path) -> Safe {
    safe(&path.to_string_lossy())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    use rustix::fs::Mode;

    use super::*;
    use crate::prompt::print_to_tty;
    use crate::test_child::{self, OnTty};

    thread_local! {
        /// Runs once when a file is written but not yet flushed.
        pub(super) static HALFWAY: std::cell::Cell<Option<Box<dyn FnOnce()>>> =
            std::cell::Cell::default();
    }

    /// Ctrl-C while the file is written stops nothing, and the file is private
    /// from the start: nothing changes its mode later, and the umask here takes
    /// nothing away.
    #[test]
    fn file_is_created_private_and_written_whole() {
        let name = "commands::export::tests::file_is_created_private_and_written_whole";
        if test_child::is_child() {
            let tty = test_child::attach_tty();
            rustix::process::umask(Mode::empty());
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("file");
            HALFWAY.set(Some(Box::new(move || {
                print_to_tty(&"halfway").unwrap();
                // Until the key has come.
                let limit = Timespec {
                    tv_sec: 60,
                    tv_nsec: 0,
                };
                let mut keys = [PollFd::new(&tty, PollFlags::IN)];
                assert_eq!(poll(&mut keys, Some(&limit)), Ok(1));
            })));
            write_new(&path, b"secret").unwrap();
            assert_eq!(fs::read(&path).unwrap(), b"secret");
            assert_eq!(fs::metadata(&path).unwrap().mode() & 0o7777, 0o600);
            return;
        }
        let mut tty = OnTty::start(name);
        tty.wait_for("halfway", 1);
        tty.type_in(b"\x03");
        tty.finish();
    }

    #[test]
    fn folder_that_cannot_be_used_is_refused_early() {
        let name = "commands::export::tests::folder_that_cannot_be_used_is_refused_early";
        if test_child::is_child() {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("file");
            for (mode, why) in [
                (0o500, Some("permission denied")),
                (0o300, Some("may not read this folder")),
                (0o700, None),
            ] {
                fs::set_permissions(tmp.path(), fs::Permissions::from_mode(mode)).unwrap();
                let error = check_target(&path).err().map(|error| error.to_string());
                match why {
                    Some(why) => assert!(error.unwrap().contains(why), "{mode:o}"),
                    None => assert_eq!(error, None),
                }
            }
            return;
        }
        test_child::run_unprivileged(name);
    }

    /// Such an item can only come from an earlier version, so there is no way to
    /// make one here.
    #[test]
    fn item_over_a_limit_is_named() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = maurus_core::DataDir {
            root: tmp.path().join("data"),
        };
        let password = maurus_core::SecretString::from("pw");
        let (mut session, _) =
            Session::init(&dir, &password, maurus_core::KdfParams::MINIMUM).unwrap();
        let vault = session.list_vaults().unwrap()[0].0;
        let item = maurus_core::ItemV1 {
            title: "Bank\u{1b}".into(),
            kind: maurus_core::ItemKind::Note,
            notes: String::from("SECRET").into(),
            fields: vec![],
        };
        let id = session.add_item(vault, &item).unwrap();
        let obstacle = ExportObstacle {
            reason: "an item can have at most 200 custom fields",
            item: Some(id),
        };
        let error = nothing_written(too_much(&mut session, &obstacle).unwrap());
        let id = &id.to_string()[..8];
        assert_eq!(
            error.to_string(),
            format!(
                "Nothing was written. Reason: {id} “Bank\\u{{1b}}” (vault “Personal”): an item can \
                 have at most 200 custom fields. Change it with `mpass edit {id}`, or make a \
                 backup of the whole data directory instead: `mpass export --help` tells how."
            )
        );
        assert_eq!(error.exit_code(), 1);
    }

    #[test]
    fn file_of_another_user_is_not_private() {
        let tmp = tempfile::tempdir().unwrap();
        let file = new_file(&tmp.path().join("file"), 0o600);
        let meta = file.metadata().unwrap();
        assert!(is_private(&meta, meta.uid()));
        assert!(!is_private(&meta, meta.uid() + 1));
    }

    fn new_file(path: &Path, mode: u32) -> File {
        let file = File::create_new(path).unwrap();
        file.set_permissions(fs::Permissions::from_mode(mode))
            .unwrap();
        file
    }

    #[test]
    fn nothing_is_written_where_others_can_read_it() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("file");
        for mode in [0o640, 0o604, 0o666, 0o755] {
            let mut file = new_file(&path, mode);
            let reason = fill(&mut file, b"secret").unwrap_err();
            assert!(reason.contains("other users"), "{reason}");
            assert_eq!(fs::read(&path).unwrap(), b"");
            assert_eq!(undo(&file, &path), "The incomplete file was removed.");
            assert!(!path.exists());
        }
        let mut file = new_file(&path, 0o600);
        fill(&mut file, b"secret").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"secret");
    }

    #[test]
    fn undo_spares_a_file_that_took_the_name() {
        let tmp = tempfile::tempdir().unwrap();
        let (path, moved) = (tmp.path().join("file"), tmp.path().join("moved"));
        let mut file = new_file(&path, 0o600);
        fill(&mut file, b"secret").unwrap();
        fs::rename(&path, &moved).unwrap();
        fs::write(&path, "theirs").unwrap();
        let told = undo(&file, &path);
        assert!(told.contains("something else moved it"), "{told}");
        assert_eq!(fs::read(&path).unwrap(), b"theirs");
        assert_eq!(fs::read(&moved).unwrap(), b"");
    }
}
