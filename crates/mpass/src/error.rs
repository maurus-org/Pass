//! The error type of the program and its exit codes.

use std::fmt;

use maurus_core::CoreError;

/// Why a command failed.
///
/// No variant may carry secret data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliError {
    /// There is no terminal to prompt on.
    NoTty,
    /// There is no clipboard to copy to.
    NoClipboard,
    /// The data directory holds no vault.
    NoVault,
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
    /// Reading or writing failed. Only the text of an
    /// [`std::io::ErrorKind`] or a path may go in here.
    Io(String),
    /// Any other error of the core.
    Core(CoreError),
}

impl CliError {
    /// The exit status of the program.
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Usage(_) | Self::Cancelled | Self::Harden(_) | Self::NoVault | Self::Io(_) => 1,
            Self::UnlockFailed => 2,
            Self::NoClipboard => 3,
            Self::NoTty => 8,
            Self::Core(error) => match error {
                CoreError::Io(_)
                | CoreError::InvalidInput(_)
                | CoreError::OutOfMemory
                | CoreError::Locked => 1,
                CoreError::Integrity(_) | CoreError::Crypto => 4,
                CoreError::NotFound | CoreError::Ambiguous(_) => 5,
                CoreError::Busy => 6,
                CoreError::IncompleteInit(_) => 7,
            },
        }
    }
}

impl From<CoreError> for CliError {
    fn from(error: CoreError) -> Self {
        Self::Core(error)
    }
}

/// The message for the user. The titles of [`CoreError::Ambiguous`] are left
/// out: they come from a vault and must be escaped by the caller.
impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let damaged = |f: &mut fmt::Formatter<'_>, reason: &str| {
            write!(
                f,
                "Vault integrity check failed: {reason}. The data may be damaged or \
                 tampered with. Do not trust this vault; restore a backup copy of the \
                 data directory."
            )
        };
        match self {
            Self::NoTty => {
                f.write_str("mpass needs an interactive terminal to read the master password")
            }
            Self::NoClipboard => {
                f.write_str("No clipboard available; use `mpass show ITEM --reveal`")
            }
            Self::NoVault => f.write_str("No vault here yet. Run `mpass init`."),
            Self::Cancelled => f.write_str("cancelled"),
            Self::UnlockFailed => {
                f.write_str("Could not unlock: wrong master password or Secret Key")
            }
            Self::Harden(what) => write!(f, "could not protect this process: {what}"),
            Self::Usage(what) => f.write_str(what),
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
    use super::*;

    #[test]
    fn exit_codes() {
        let core = CliError::Core;
        for (error, code) in [
            (CliError::Usage("x".into()), 1),
            (CliError::Cancelled, 1),
            (CliError::Harden("x"), 1),
            (CliError::NoVault, 1),
            (CliError::Io("x".into()), 1),
            (core(CoreError::Io("x".into())), 1),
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
            (CliError::NoTty, 8),
        ] {
            assert_eq!(error.exit_code(), code, "{error:?}");
        }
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
