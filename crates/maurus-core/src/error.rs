//! The error type of this crate.

use std::fmt;

use maurus_crypto::CryptoError;

use crate::{ExportKind, ItemSummary};

/// Failure of a `maurus-core` operation.
///
/// No variant may carry secret data. `Debug` leaves out the contents of
/// [`CoreError::Ambiguous`], the title in [`CoreError::BadEntry`], and whatever
/// can hold a path.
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
    /// There is no space on the disk of the data directory. Nothing was
    /// changed.
    DiskFull,
    /// The data directory, or its disk, cannot be written. Nothing was changed.
    ReadOnly,
    /// The disk failed while a change was being completed. It may have been made
    /// or not. As [`CoreError::Io`].
    OutcomeUnknown(String),
    /// The `secret-key` file at this path does not hold a Secret Key: it is
    /// damaged or mistyped. One that holds another key is
    /// [`CoreError::Crypto`].
    BadSecretKeyFile(String),
    /// The database, or an item in it, was made by another version of this
    /// program, an older or a newer one.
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
    /// The file is no encrypted export that this version can read: what it is
    /// instead. Never [`ExportKind::Encrypted`].
    BadExport(ExportKind),
    /// An export would hold, or holds, more than is allowed: the limit.
    OverLimit(&'static str),
    /// A vault or an item of an export that is not acceptable. Nothing was
    /// imported or exported.
    BadEntry {
        /// The position of the vault in the export, from 0.
        vault: usize,
        /// The position of the item in the vault, from 0. `None` if it is the
        /// vault itself.
        item: Option<usize>,
        /// The title of the item, or the name of the vault. Whoever made the
        /// file chose it, so neither `Display` nor `Debug` shows it: escape
        /// and shorten it.
        title: String,
        /// What is wrong.
        reason: &'static str,
    },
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
            Self::DiskFull => f.write_str("DiskFull"),
            Self::ReadOnly => f.write_str("ReadOnly"),
            Self::OutcomeUnknown(_) => f.write_str("OutcomeUnknown(..)"),
            Self::BadSecretKeyFile(_) => f.write_str("BadSecretKeyFile(..)"),
            Self::UnsupportedVersion => f.write_str("UnsupportedVersion"),
            Self::InvalidInput(what) => f.debug_tuple("InvalidInput").field(what).finish(),
            Self::OutOfMemory => f.write_str("OutOfMemory"),
            Self::IncompleteInit(_) => f.write_str("IncompleteInit(..)"),
            Self::BadExport(kind) => f.debug_tuple("BadExport").field(kind).finish(),
            Self::OverLimit(limit) => f.debug_tuple("OverLimit").field(limit).finish(),
            Self::BadEntry {
                vault,
                item,
                title: _,
                reason,
            } => f
                .debug_struct("BadEntry")
                .field("vault", vault)
                .field("item", item)
                .field("reason", reason)
                .finish_non_exhaustive(),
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
            Self::DiskFull => f.write_str("the disk is full"),
            Self::ReadOnly => {
                f.write_str("the data directory can't be written: it, or its disk, is read-only")
            }
            Self::OutcomeUnknown(cause) => write!(
                f,
                "the disk failed while a change was being saved, so it may have been saved or \
                 not: {cause}"
            ),
            Self::BadSecretKeyFile(path) => write!(
                f,
                "{path} does not hold a valid Secret Key: the file is damaged or mistyped. \
                 Compare it with the key you wrote down, M1-..., which has to be alone in it, on \
                 one line. Correct it with a text editor, or restore the file from a backup of \
                 the data directory. Leave the other files as they are."
            ),
            Self::UnsupportedVersion => f.write_str(
                "this vault was made by another version of mpass, an older or a newer one, and \
                 this version cannot read it. It is not damaged: keep it. The version that made \
                 it can open it; if that is a newer one, update mpass",
            ),
            Self::InvalidInput(what) => f.write_str(what),
            Self::OutOfMemory => f.write_str("not enough memory"),
            Self::IncompleteInit(advice) => f.write_str(advice),
            Self::BadExport(kind) => f.write_str(match kind {
                ExportKind::Encrypted => "not an acceptable export",
                ExportKind::Plaintext => "this is a plaintext export, not an encrypted one",
                ExportKind::NotAnExport => "this is not an export made by mpass",
                ExportKind::NewerVersion => "this export was made by a newer version of mpass",
                ExportKind::BadParameters => {
                    "this export is not genuine: no mpass writes one with such parameters"
                }
            }),
            Self::OverLimit(limit) => write!(f, "over a limit: {limit}"),
            // People count from 1.
            Self::BadEntry {
                vault,
                item: Some(item),
                title: _,
                reason,
            } => write!(f, "item {} of vault {}: {reason}", item + 1, vault + 1),
            Self::BadEntry {
                vault,
                item: None,
                title: _,
                reason,
            } => write!(f, "vault {}: {reason}", vault + 1),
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
    fn bad_entry_shows_positions_but_no_title() {
        let error = |item| CoreError::BadEntry {
            vault: 1,
            item,
            title: "evil".into(),
            reason: "the title is empty",
        };
        let item = error(Some(4));
        assert_eq!(item.to_string(), "item 5 of vault 2: the title is empty");
        assert_eq!(error(None).to_string(), "vault 2: the title is empty");
        for error in [item, error(None)] {
            assert!(!format!("{error:?} {error:#?} {error}").contains("evil"));
        }
    }

    #[test]
    fn ambiguous_display_does_not_list_matches() {
        let error = CoreError::Ambiguous(vec![summary("bank")]);
        assert!(!error.to_string().contains("bank"));
    }
}
