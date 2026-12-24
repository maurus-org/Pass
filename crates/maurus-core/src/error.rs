//! The error type of this crate.

use std::fmt;

use maurus_crypto::CryptoError;

use crate::ItemSummary;

/// Failure of a `maurus-core` operation.
///
/// No variant may carry secret data. `Debug` leaves out the contents of
/// [`CoreError::Ambiguous`], [`CoreError::Io`] and [`CoreError::IncompleteInit`].
#[derive(Clone, PartialEq, Eq)]
pub enum CoreError {
    /// The vault is locked.
    Locked,
    /// A cryptographic operation failed.
    Crypto,
    /// Stored or received data failed a check. The message holds no secrets.
    Integrity(&'static str),
    /// Nothing matched.
    NotFound,
    /// More than one item matched: these.
    Ambiguous(Vec<ItemSummary>),
    /// The item, vault or account was changed since it was read. Nothing was
    /// written.
    Changed,
    /// The store is in use by someone else.
    Busy,
    /// Reading or writing failed. Only the text of an [`std::io::ErrorKind`]
    /// or a path may go in here, never text derived from a secret.
    Io(String),
    /// The database was made by another version of this program.
    UnsupportedVersion,
    /// The caller passed a value that is not accepted.
    InvalidInput(&'static str),
    /// The memory for the key derivation could not be allocated. Says nothing
    /// about the password: it was not tried.
    OutOfMemory,
    /// The data directory is left from an `init` that did not finish. Holds
    /// what to do about it: only paths and fixed text, and only ever advice to
    /// move files away, never to delete them.
    IncompleteInit(String),
}

impl fmt::Debug for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Locked => f.write_str("Locked"),
            Self::Crypto => f.write_str("Crypto"),
            Self::Integrity(what) => f.debug_tuple("Integrity").field(what).finish(),
            Self::NotFound => f.write_str("NotFound"),
            Self::Ambiguous(matches) => write!(f, "Ambiguous({} matches)", matches.len()),
            Self::Changed => f.write_str("Changed"),
            Self::Busy => f.write_str("Busy"),
            Self::Io(_) => f.write_str("Io(..)"),
            Self::UnsupportedVersion => f.write_str("UnsupportedVersion"),
            Self::InvalidInput(what) => f.debug_tuple("InvalidInput").field(what).finish(),
            Self::OutOfMemory => f.write_str("OutOfMemory"),
            Self::IncompleteInit(_) => f.write_str("IncompleteInit(..)"),
        }
    }
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Locked => f.write_str("the vault is locked"),
            Self::Crypto => f.write_str("decryption or verification failed"),
            Self::Integrity(what) => write!(f, "integrity check failed: {what}"),
            Self::NotFound => f.write_str("not found"),
            // The matches are left to the caller to present.
            Self::Ambiguous(_) => f.write_str("more than one item matches"),
            Self::Changed => f.write_str("it was changed meanwhile"),
            Self::Busy => f.write_str("the store is busy"),
            Self::Io(cause) => write!(f, "input/output error: {cause}"),
            Self::UnsupportedVersion => {
                f.write_str("this vault was made by another version of mpass; update mpass")
            }
            Self::InvalidInput(what) => f.write_str(what),
            Self::OutOfMemory => f.write_str("not enough memory"),
            Self::IncompleteInit(advice) => f.write_str(advice),
        }
    }
}

impl std::error::Error for CoreError {}

/// Drops the detail: every cryptographic failure looks the same. Only a lack
/// of memory is kept apart. It depends on no secret, and must not look like a
/// wrong password.
impl From<CryptoError> for CoreError {
    fn from(error: CryptoError) -> Self {
        match error {
            CryptoError::OutOfMemory => Self::OutOfMemory,
            CryptoError::Decrypt
            | CryptoError::InvalidParams
            | CryptoError::InvalidEncoding
            | CryptoError::BadSignature => Self::Crypto,
        }
    }
}

#[cfg(test)]
mod tests {
    use maurus_crypto::CryptoError;

    use super::*;
    use crate::Id;

    fn summary(title: &str) -> ItemSummary {
        ItemSummary {
            id: Id([1; 16]),
            vault: Id([2; 16]),
            title: title.to_owned(),
            username: None,
            urls: Vec::new(),
        }
    }

    #[test]
    fn crypto_errors_map_to_crypto() {
        for error in [
            CryptoError::Decrypt,
            CryptoError::InvalidParams,
            CryptoError::InvalidEncoding,
            CryptoError::BadSignature,
        ] {
            assert_eq!(CoreError::from(error), CoreError::Crypto);
        }
    }

    #[test]
    fn out_of_memory_is_not_a_crypto_failure() {
        let error = CoreError::from(CryptoError::OutOfMemory);
        assert_eq!(error, CoreError::OutOfMemory);
        assert_eq!(error.to_string(), "not enough memory");
    }

    #[test]
    fn debug_omits_matches_and_io_detail() {
        let ambiguous = CoreError::Ambiguous(vec![summary("bank 1"), summary("bank 2")]);
        assert_eq!(format!("{ambiguous:?}"), "Ambiguous(2 matches)");
        let io = CoreError::Io("/home/alice/vault".into());
        assert_eq!(format!("{io:?}"), "Io(..)");
        let incomplete = CoreError::IncompleteInit("/home/alice/vault".into());
        assert_eq!(format!("{incomplete:?}"), "IncompleteInit(..)");
        assert_eq!(
            format!("{:?}", CoreError::InvalidInput("invalid id")),
            "InvalidInput(\"invalid id\")"
        );
    }

    #[test]
    fn ambiguous_display_does_not_list_matches() {
        let error = CoreError::Ambiguous(vec![summary("bank")]);
        assert!(!error.to_string().contains("bank"));
    }
}
