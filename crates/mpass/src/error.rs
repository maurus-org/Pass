//! The error type of the program and its exit codes.

use std::fmt;

use maurus_core::CoreError;

use crate::render::Label;

/// Why a command failed.
///
/// No variant may carry secret data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliError {
    /// There is no terminal to prompt on.
    NoTty,
    /// There is no clipboard to copy to.
    NoClipboard,
    /// This data directory holds no vault.
    NoVault(String),
    /// The user stopped the command.
    Cancelled,
    /// Wrong master password or Secret Key. Built only where
    /// `Session::unlock` returns [`CoreError::Crypto`]: anywhere else that
    /// error means damaged or forged data, not a typing mistake.
    UnlockFailed,
    /// The process could not be protected: which step failed.
    Harden(&'static str),
    /// The command or an answer was not acceptable. Never repeats a secret.
    Usage(String),
    /// The item or vault that was asked for does not exist: what to do, not
    /// escaped.
    NoMatch(String),
    /// Several items or vaults match: these.
    Ambiguous(Vec<Label>),
    /// It is not clear which vault an item is for: why, and the vaults.
    WhichVault(&'static str, Vec<Label>),
    /// Another program got in the way: what was not done, not escaped.
    Conflict(String),
    /// There is a database but no `secret-key` file: the path it should have.
    NoSecretKey(String),
    /// Reading or writing failed. Only the text of an
    /// [`std::io::ErrorKind`] or a path may go in here.
    Io(String),
    /// An error in the words of the command it stopped, not escaped, and what
    /// it was, for the exit status.
    Told(String, Box<CliError>),
    /// Any other error of the core.
    Core(CoreError),
}

impl CliError {
    /// The exit status of the program.
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Usage(_)
            | Self::Cancelled
            | Self::Harden(_)
            | Self::NoVault(_)
            | Self::WhichVault(..)
            | Self::Io(_) => 1,
            Self::UnlockFailed => 2,
            Self::NoClipboard => 3,
            Self::NoMatch(_) | Self::Ambiguous(_) => 5,
            Self::Conflict(_) => 6,
            Self::NoSecretKey(_) => 7,
            Self::NoTty => 8,
            Self::Told(_, error) => error.exit_code(),
            Self::Core(error) => match error {
                CoreError::Io(_)
                | CoreError::DiskFull
                | CoreError::ReadOnly
                | CoreError::OutcomeUnknown(_)
                | CoreError::InvalidInput(_)
                | CoreError::OutOfMemory
                | CoreError::UnsupportedVersion
                | CoreError::BadExport(_)
                | CoreError::OverLimit(_)
                | CoreError::BadEntry { .. }
                | CoreError::Locked => 1,
                CoreError::Integrity(_) | CoreError::Crypto => 4,
                CoreError::NotFound | CoreError::Ambiguous(_) => 5,
                CoreError::Busy | CoreError::Changed => 6,
                CoreError::IncompleteInit(_) | CoreError::BadSecretKeyFile(_) => 7,
            },
        }
    }
}

impl From<CoreError> for CliError {
    fn from(error: CoreError) -> Self {
        Self::Core(error)
    }
}

/// The message for the user, not escaped yet. The caller lists the matches of
/// [`CliError::Ambiguous`] and the vaults of [`CliError::WhichVault`] after
/// it, one a line.
impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let damaged = |f: &mut fmt::Formatter<'_>, reason: &str| {
            write!(
                f,
                "Vault integrity check failed: {reason}. The data may be damaged or \
                 tampered with. Do not rely on it. Move the whole data directory aside and \
                 KEEP it, then restore a backup into an empty one."
            )
        };
        match self {
            Self::NoTty => {
                f.write_str("mpass needs an interactive terminal to read the master password")
            }
            Self::NoClipboard => {
                f.write_str("No clipboard available; use `mpass show ITEM --reveal`")
            }
            Self::NoVault(dir) => write!(f, "No vault in {dir} yet. Run `mpass init`."),
            Self::Cancelled => f.write_str("cancelled"),
            Self::UnlockFailed => {
                f.write_str("Could not unlock: wrong master password or Secret Key")
            }
            Self::Harden(what) => write!(f, "could not protect this process: {what}"),
            Self::Usage(what) => f.write_str(what),
            Self::WhichVault(text, _) => f.write_str(text),
            Self::Ambiguous(_) => {
                f.write_str("more than one match: use one of these id prefixes instead")
            }
            Self::NoMatch(text) | Self::Conflict(text) | Self::Told(text, _) => f.write_str(text),
            Self::NoSecretKey(path) => write!(
                f,
                "{path} is missing, and without it this vault cannot be unlocked. Restore the \
                 file from a backup of the data directory. If you still have the Secret Key you \
                 wrote down, you can make the file again: with a text editor, create {path} \
                 holding only the key, M1-..., on one line, and then set its mode to 0600 \
                 (chmod 600)."
            ),
            Self::Io(cause) => write!(f, "input/output error: {cause}"),
            Self::Core(CoreError::Integrity(reason)) => damaged(f, reason),
            Self::Core(CoreError::Crypto) => damaged(f, &CoreError::Crypto.to_string()),
            Self::Core(CoreError::Busy) => f.write_str("vault is busy, try again"),
            Self::Core(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for CliError {}

#[cfg(test)]
mod tests {
    use maurus_core::ExportKind;

    use super::*;

    #[test]
    fn exit_codes() {
        let core = CliError::Core;
        for (error, code) in [
            (CliError::Usage("x".into()), 1),
            (CliError::Cancelled, 1),
            (CliError::Harden("x"), 1),
            (CliError::NoVault("x".into()), 1),
            (CliError::Io("x".into()), 1),
            (core(CoreError::Io("x".into())), 1),
            (core(CoreError::DiskFull), 1),
            (core(CoreError::ReadOnly), 1),
            (core(CoreError::OutcomeUnknown("x".into())), 1),
            (core(CoreError::BadSecretKeyFile("x".into())), 7),
            (core(CoreError::InvalidInput("x")), 1),
            (core(CoreError::OutOfMemory), 1),
            (core(CoreError::Locked), 1),
            (CliError::UnlockFailed, 2),
            (CliError::NoClipboard, 3),
            (core(CoreError::Integrity("x")), 4),
            (core(CoreError::Crypto), 4),
            (core(CoreError::NotFound), 5),
            (core(CoreError::Ambiguous(vec![])), 5),
            (core(CoreError::Busy), 6),
            (core(CoreError::IncompleteInit("x".into())), 7),
            (CliError::NoMatch("x".into()), 5),
            (CliError::Ambiguous(vec![]), 5),
            (CliError::WhichVault("x", vec![]), 1),
            (CliError::Conflict("x".into()), 6),
            (CliError::NoSecretKey("x".into()), 7),
            (core(CoreError::Changed), 6),
            (core(CoreError::UnsupportedVersion), 1),
            (core(CoreError::BadExport(ExportKind::Plaintext)), 1),
            (core(CoreError::OverLimit("x")), 1),
            (
                core(CoreError::BadEntry {
                    vault: 0,
                    item: None,
                    title: "x".into(),
                    reason: "x",
                }),
                1,
            ),
            (CliError::NoTty, 8),
            (CliError::Told("x".into(), Box::new(CliError::NoTty)), 8),
        ] {
            assert_eq!(error.exit_code(), code, "{error:?}");
        }
    }

    /// Someone in a panic must not overwrite what could be recovered.
    #[test]
    fn damaged_data_is_to_be_kept() {
        assert_eq!(
            CliError::from(CoreError::Integrity("reason")).to_string(),
            "Vault integrity check failed: reason. The data may be damaged or tampered with. \
             Do not rely on it. Move the whole data directory aside and KEEP it, then restore \
             a backup into an empty one."
        );
    }

    #[test]
    fn only_a_failed_unlock_mentions_the_password() {
        assert_eq!(
            CliError::UnlockFailed.to_string(),
            "Could not unlock: wrong master password or Secret Key"
        );
        assert_eq!(
            CliError::from(CoreError::OutOfMemory).to_string(),
            "not enough memory"
        );
        let crypto = CliError::from(CoreError::Crypto).to_string();
        assert!(crypto.starts_with("Vault integrity check failed: "));
        assert!(!crypto.contains("password"));
        // Advice is passed on as it is.
        let advice = CliError::from(CoreError::IncompleteInit("move it".into()));
        assert_eq!(advice.to_string(), "move it");
    }
}
