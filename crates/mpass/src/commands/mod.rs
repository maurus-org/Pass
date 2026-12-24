//! The commands, and what several of them need.

mod export;
pub mod r#gen;
mod import;
mod init;
mod item;
mod passwd;
mod totp;
mod vault;

use std::ffi::OsString;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use maurus_core::{CoreError, DataDir, SecretString, Session, Zeroizing};

use crate::cli::Command;
use crate::clipboard::{self, CLEAR_AFTER, copy_with_autoclear};
use crate::error::CliError;
use crate::prompt::{ANSWER_YES_OR_NO, print_to_tty, prompt_choice, prompt_secret_for};
use crate::render::{Piece, Safe, join, safe, short_quoted, warn};

/// Runs a command. `warnings` are those of `harden_process`.
pub fn run(command: Command, warnings: &[&'static str]) -> Result<(), CliError> {
    match command {
        Command::Init => init::init(warnings),
        Command::EmergencyKit => init::emergency_kit(),
        Command::Vault(command) => vault::run(command),
        Command::Add(command) => item::add(command),
        Command::List { query, vault } => item::list(query.as_deref(), vault.as_deref()),
        Command::Show { item, reveal } => item::show(&item.item, reveal),
        Command::Get { item, field, copy } => item::get(&item.item, field.as_deref(), copy),
        Command::Edit {
            item,
            generate: true,
            copy,
        } => item::edit_generate(&item.item, copy),
        Command::Edit { item, .. } => item::edit(&item.item),
        Command::Rm(item) => item::rm(&item.item),
        Command::Gen(args) => r#gen::run(&args),
        Command::Totp { item, copy } => totp::run(&item.item, copy),
        Command::Passwd => passwd::run(),
        Command::Export(args) => export::run(&args),
        Command::Import { file } => import::run(&file),
        Command::ClipServe { seconds } => clipboard::serve(seconds),
    }
}

/// What there is in a data directory.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Present {
    Nothing,
    /// A vault that can only be read.
    ReadOnly,
    Vault,
}

/// Whether there is a vault. Everything that can be wrong without the password
/// being so is reported here, before it is asked for.
///
/// # Errors
/// [`CoreError::Io`] if the directory is not private;
/// [`CoreError::IncompleteInit`] if `vault.db` is missing but files that
/// belong to one are there; [`CliError::NoSecretKey`]; errors of
/// [`Session::check`] and [`Session::check_secret_key`].
fn look_for_vault(dir: &mut DataDir) -> Result<Present, CliError> {
    match dir.check_permissions() {
        Ok(()) => {}
        Err(CoreError::NotFound) => return Ok(Present::Nothing),
        Err(error) => return Err(error.into()),
    }
    let db = dir.db_path();
    let secret_key = dir.secret_key_path();
    if exists(&db)? {
        let writable = Session::check(dir)?;
        // Not secret, unlike what is in it: any `ls` shows it.
        if !exists(&secret_key)? {
            return Err(CliError::NoSecretKey(secret_key.display().to_string()));
        }
        // Nor is whether it can be a key at all: that says nothing about which.
        Session::check_secret_key(dir)?;
        return Ok(if writable {
            Present::Vault
        } else {
            Present::ReadOnly
        });
    }
    let side = |suffix: &str| {
        let mut name = OsString::from(&db);
        name.push(suffix);
        PathBuf::from(name)
    };
    for left in [secret_key, side("-wal"), side("-shm"), side("-journal")] {
        if exists(&left)? {
            return Err(CliError::Core(CoreError::IncompleteInit(format!(
                "{} exists but there is no vault.db. If you had a vault here, it may have \
                 been moved or lost: look for a backup of the data directory first. If an \
                 earlier mpass init did not finish, move the file to another folder and run \
                 mpass init again.",
                left.display()
            ))));
        }
    }
    Ok(Present::Nothing)
}

/// Whether anything, a dangling symlink included, is at `path`.
fn exists(path: &Path) -> Result<bool, CliError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(CliError::Io(format!(
            "{}: {}",
            path.display(),
            error.kind()
        ))),
    }
}

/// What a command does with the vault.
#[derive(Clone, Copy, PartialEq, Eq)]
enum To {
    Read,
    Change,
}

/// Asks for the master password and opens the account. If it is [`To::Change`]
/// something that can only be read, that is told before any question.
fn unlock(to: To) -> Result<Session, CliError> {
    unlock_with_password(to).map(|(session, _)| session)
}

/// [`unlock`], and the password.
fn unlock_with_password(to: To) -> Result<(Session, SecretString), CliError> {
    let mut dir = DataDir::resolve()?;
    let no_vault = |dir: &DataDir| CliError::NoVault(dir.root.display().to_string());
    match look_for_vault(&mut dir)? {
        Present::Nothing => return Err(no_vault(&dir)),
        Present::ReadOnly if to == To::Change => {
            return Err(failed_write(CoreError::ReadOnly, "nothing was changed"));
        }
        Present::ReadOnly | Present::Vault => {}
    }
    // Asked again only for an answer that cannot be a password.
    again(|| {
        let dir = dir.clone();
        // It takes a moment, in which people start to type the next answer. It only
        // reads, so it can be cut short.
        prompt_secret_for(&"Master password: ", move |password| {
            let session = Session::unlock(&dir, &password).map_err(|error| match error {
                // Only here is it a matter of the password.
                CoreError::Crypto => CliError::UnlockFailed,
                // It was there a moment ago.
                CoreError::NotFound => no_vault(&dir),
                error => error.into(),
            })?;
            Ok((session, password))
        })
    })
}

/// Asks again while an answer is not acceptable, saying why, so that a slip
/// does not lose what was typed before. Ctrl-C ends it.
fn again<T>(mut ask: impl FnMut() -> Result<T, CliError>) -> Result<T, CliError> {
    loop {
        match ask() {
            Err(CliError::Usage(reason)) => tell(&[&safe(&reason)])?,
            done => return done,
        }
    }
}

/// Does `work`. While another program keeps the vault busy, or the disk is full,
/// offers to try again, so that what the user has typed is not lost.
/// `nothing_yet` says that nothing has happened so far.
///
/// # Errors
/// [`CoreError::Busy`] or [`CoreError::DiskFull`] if the user does not want to;
/// else those of `work`.
fn retrying<T>(
    nothing_yet: &'static str,
    mut work: impl FnMut() -> Result<T, CliError>,
) -> Result<T, CliError> {
    loop {
        let (error, why) = match work() {
            Err(CliError::Core(error @ CoreError::Busy)) => {
                (error, "The vault is busy: another program is using it. ")
            }
            Err(CliError::Core(error @ CoreError::DiskFull)) => {
                (error, "The disk is full: make some room on it first. ")
            }
            done => return done,
        };
        tell(&[&why, &nothing_yet])?;
        if !confirm(&"Try again? [Y/n] ", true)? {
            return Err(error.into());
        }
    }
}

/// An error of a command that changes the vault, so that it says whether it did.
/// `nothing` says that it did not, as in "nothing was saved".
fn failed_write(error: CoreError, nothing: &str) -> CliError {
    let text = match &error {
        CoreError::Busy => return CliError::Conflict(format!("the vault is busy; {nothing}")),
        CoreError::DiskFull | CoreError::ReadOnly | CoreError::Io(_) => {
            format!("{error}; {nothing}")
        }
        CoreError::OutcomeUnknown(cause) => format!(
            "The disk failed at the last moment. The change may or may not have been made: check \
             that before you try again. ({cause})"
        ),
        _ => return error.into(),
    };
    CliError::Told(text, Box::new(error.into()))
}

/// Adds the title to [`CoreError::BadEntry`], which leaves it out because whoever
/// made the export chose it. Other errors stay as they are.
fn name_entry(error: CoreError) -> CliError {
    let CoreError::BadEntry {
        vault,
        item,
        title,
        reason,
    } = &error
    else {
        return error.into();
    };
    // People count from 1.
    let place = match item {
        Some(item) => format!("item {} of vault {}", item + 1, vault + 1),
        None => format!("vault {}", vault + 1),
    };
    let text = format!("{place}, {}: {reason}", short_quoted(title).text());
    CliError::Told(text, Box::new(error.into()))
}

/// Whether `value`, pasted into a terminal, could do more than appear there: a
/// line break runs a command, and an escape sequence can turn off what protects a
/// terminal from that.
fn has_controls(value: &str) -> bool {
    value.chars().any(char::is_control)
}

/// Copies `value` and says, on standard error, `what` it was and when it goes.
/// `otherwise` is what to use without a clipboard. If the value could run commands
/// where it is pasted, asks first.
fn copy(value: &Zeroizing<String>, what: &Safe, otherwise: &str) -> Result<(), CliError> {
    if has_controls(value) {
        let ask = || {
            tell(&[
                &"Careful: ",
                what,
                &" holds control characters. Pasted into a terminal, it could run commands.",
            ])?;
            confirm(&"Copy it anyway? [y/N] ", false)
        };
        let refused = match ask() {
            Ok(true) => None,
            Ok(false) => Some(CliError::Cancelled),
            // Without a terminal there is nobody to say yes.
            Err(error) => Some(error),
        };
        if let Some(error) = refused {
            let text = match error {
                CliError::Cancelled => "nothing was copied".to_owned(),
                _ => format!(
                    "nothing was copied: the value holds control characters, and nobody could be \
                     asked about it ({error})"
                ),
            };
            return Err(CliError::Told(text, Box::new(error)));
        }
    }
    copy_with_autoclear(value, CLEAR_AFTER).map_err(|error| match error {
        CliError::NoClipboard => CliError::Told(
            format!("No clipboard available; use {otherwise}"),
            Box::new(error),
        ),
        error => error,
    })?;
    let seconds = safe(&CLEAR_AFTER.as_secs().to_string());
    warn(&[
        &"Copied ",
        what,
        &". It will be cleared from the clipboard within ",
        &seconds,
        &" s.",
    ]);
    Ok(())
}

/// Refuses an empty name for an item or a vault, before the password.
fn not_empty(name: &str, message: &'static str) -> Result<(), CliError> {
    if name.trim().is_empty() {
        return Err(CliError::Usage(message.to_owned()));
    }
    Ok(())
}

/// Writes a line to the terminal, as a part of the dialogue there.
fn tell(parts: &[&dyn Piece]) -> Result<(), CliError> {
    print_to_tty(&join(&[&join(parts), &"\n"]))
}

/// [`tell`], for what must reach the user: if there is no terminal any more, on
/// standard error. Never on standard output, which may lead elsewhere.
fn tell_or_warn(parts: &[&dyn Piece]) {
    if tell(parts).is_err() {
        warn(parts);
    }
}

/// Asks a question with a default for Enter alone, but not for Ctrl-D. `question` ends in
/// `[y/N] ` or `[Y/n] `.
fn confirm(question: &impl Piece, default: bool) -> Result<bool, CliError> {
    again(|| {
        let answer = prompt_choice(question)?;
        let answer = answer.map(|answer| answer.trim().to_lowercase());
        match answer.as_deref() {
            Some("") => Ok(default),
            Some("y" | "yes") => Ok(true),
            Some("n" | "no") => Ok(false),
            _ => Err(CliError::Usage(ANSWER_YES_OR_NO.to_owned())),
        }
    })
}
