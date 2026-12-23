//! The item schema (version 1) and access levels.

use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::CoreError;

// The order of fields and variants below is the stored format (see
// `encoding`). Changing it needs a new schema version.

/// A vault item, schema version 1.
///
/// `Debug` prints no secrets, user names, addresses or field values.
///
/// Equality on secret-bearing types is test-only (`test-util`): it is not
/// constant-time. Production change detection must compare encodings with
/// `ct_eq`.
#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "test-util"), derive(PartialEq, Eq))]
pub struct ItemV1 {
    /// Name shown in listings.
    pub title: String,
    /// What the item holds.
    pub kind: ItemKind,
    /// Free text, treated as secret.
    pub notes: Zeroizing<String>,
    /// Further fields, in the user's order.
    pub fields: Vec<CustomField>,
}

/// The type-specific part of an item.
#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "test-util"), derive(PartialEq, Eq))]
pub enum ItemKind {
    /// Credentials for a site or service.
    Login {
        /// User name or email address.
        username: String,
        /// The password.
        password: Zeroizing<String>,
        /// Addresses the credentials belong to.
        urls: Vec<String>,
        /// One-time password secret, if any.
        totp: Option<Zeroizing<String>>,
    },
    /// A secure note: only the common fields.
    Note,
}

/// A user-defined field.
#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "test-util"), derive(PartialEq, Eq))]
pub struct CustomField {
    /// Label of the field.
    pub name: String,
    /// Content of the field.
    pub value: Zeroizing<String>,
    /// Whether the value is secret.
    pub hidden: bool,
}

/// Printed by `Debug` in place of a secret.
struct Redacted;

impl fmt::Debug for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

// The `Debug` impls destructure without `..`, so that a new field cannot be
// added without deciding whether it is secret.

impl fmt::Debug for ItemV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            title,
            kind,
            notes: _,
            fields,
        } = self;
        f.debug_struct("ItemV1")
            .field("title", title)
            .field("kind", kind)
            .field("notes", &Redacted)
            .field("fields", fields)
            .finish()
    }
}

impl fmt::Debug for ItemKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Login {
                username: _,
                password: _,
                urls,
                totp,
            } => f
                .debug_struct("Login")
                .field("username", &Redacted)
                .field("password", &Redacted)
                .field("urls", &format_args!("[{} redacted]", urls.len()))
                .field("totp", &totp.as_ref().map(|_| Redacted))
                .finish(),
            Self::Note => f.write_str("Note"),
        }
    }
}

impl fmt::Debug for CustomField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            name,
            value: _,
            hidden,
        } = self;
        f.debug_struct("CustomField")
            .field("name", name)
            .field("value", &Redacted)
            .field("hidden", hidden)
            .finish()
    }
}

/// Access level of a grant.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    /// May read items.
    Read = 1,
    /// May also change items.
    Write = 2,
    /// May also manage access.
    Manage = 3,
}

impl Level {
    /// The level encoded by `byte`.
    ///
    /// # Errors
    /// [`CoreError::InvalidInput`] if `byte` is not 1, 2 or 3.
    pub fn from_u8(byte: u8) -> Result<Self, CoreError> {
        match byte {
            1 => Ok(Self::Read),
            2 => Ok(Self::Write),
            3 => Ok(Self::Manage),
            _ => Err(CoreError::InvalidInput("invalid access level")),
        }
    }

    /// The byte that encodes this level.
    #[must_use]
    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use zeroize::Zeroizing;

    use super::*;
    use crate::CoreError;

    pub(crate) fn secret(s: &str) -> Zeroizing<String> {
        Zeroizing::new(s.to_owned())
    }

    pub(crate) fn login() -> ItemV1 {
        ItemV1 {
            title: "Mail".to_owned(),
            kind: ItemKind::Login {
                username: "alice".to_owned(),
                password: secret("pw-SECRET-1"),
                urls: vec!["https://example.com".to_owned()],
                totp: Some(secret("totp-SECRET-2")),
            },
            notes: secret("notes-SECRET-3"),
            fields: vec![
                CustomField {
                    name: "pin".to_owned(),
                    value: secret("hidden-SECRET-4"),
                    hidden: true,
                },
                CustomField {
                    name: "plan".to_owned(),
                    value: secret("visible-value"),
                    hidden: false,
                },
            ],
        }
    }

    #[test]
    fn item_debug_redacts_secrets() {
        let item = login();
        let outputs = [
            format!("{item:?}"),
            format!("{item:#?}"),
            format!("{:?}", item.kind),
            format!("{:?}", item.fields),
        ];
        for output in &outputs {
            for absent in ["SECRET", "alice", "example.com", "visible-value"] {
                assert!(!output.contains(absent), "{absent}: {output}");
            }
        }
        assert!(outputs[0].contains("Mail"));
        assert!(outputs[0].contains("urls: [1 redacted]"));
        assert!(outputs[0].contains("[REDACTED]"));
    }

    #[test]
    fn level_from_u8_strict() {
        for (byte, level) in [(1, Level::Read), (2, Level::Write), (3, Level::Manage)] {
            assert_eq!(Level::from_u8(byte), Ok(level));
            assert_eq!(level.as_u8(), byte);
        }
        for byte in [0, 4, 255] {
            assert_eq!(
                Level::from_u8(byte),
                Err(CoreError::InvalidInput("invalid access level"))
            );
        }
    }
}
