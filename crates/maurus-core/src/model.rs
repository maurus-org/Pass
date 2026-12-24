//! The item schema (version 1) and access levels.

use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{CoreError, totp_now};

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

/// The most custom fields an item can have.
pub const MAX_ITEM_FIELDS: usize = 200;
/// The most web addresses an item can have.
pub const MAX_ITEM_URLS: usize = 100;
/// Said of an item with more than [`MAX_ITEM_FIELDS`].
pub(crate) const TOO_MANY_FIELDS: &str = "an item can have at most 200 custom fields";
/// Said of an item with more than [`MAX_ITEM_URLS`].
pub(crate) const TOO_MANY_URLS: &str = "an item can have at most 100 web addresses";

/// Checks what every stored item must keep to, whoever made it:
///
/// - the title is not blank, and every custom field has a name;
/// - only the notes have line breaks (`\n` or `\r`);
/// - a TOTP secret is one that [`totp_now`] accepts;
/// - there are at most [`MAX_ITEM_FIELDS`] custom fields and [`MAX_ITEM_URLS`]
///   web addresses.
///
/// Text that is only hostile, such as escape codes or text-direction
/// characters, is accepted: it is escaped wherever it is shown.
///
/// Apart from the numbers, this must never refuse an item that some version of
/// `mpass` could store through its prompts, or it could no longer be edited or
/// exported.
///
/// # Errors
/// [`CoreError::InvalidInput`] with what is wrong. It repeats no value.
pub fn check_item(item: &ItemV1) -> Result<(), CoreError> {
    check_values(item)?;
    check_counts(Counts::default(), Counts::of(item))
}

/// [`check_item`] without the numbers of fields and addresses.
pub(crate) fn check_values(item: &ItemV1) -> Result<(), CoreError> {
    let refuse_if = |wrong: bool, reason| match wrong {
        true => Err(CoreError::InvalidInput(reason)),
        false => Ok(()),
    };
    let broken = |text: &str| text.contains(['\n', '\r']);
    // Without `..`, so that a new field cannot be forgotten.
    let ItemV1 {
        title,
        kind,
        notes: _,
        fields,
    } = item;
    refuse_if(title.trim().is_empty(), "the title is empty")?;
    refuse_if(broken(title), "the title holds a line break")?;
    match kind {
        ItemKind::Login {
            username,
            password,
            urls,
            totp,
        } => {
            refuse_if(broken(username), "the username holds a line break")?;
            refuse_if(broken(password), "the password holds a line break")?;
            for url in urls {
                refuse_if(broken(url), "a web address holds a line break")?;
            }
            if let Some(secret) = totp {
                // Whether it is accepted does not depend on the time.
                refuse_if(totp_now(secret, 0).is_err(), "the TOTP secret is not valid")?;
            }
        }
        ItemKind::Note => {}
    }
    for CustomField {
        name,
        value,
        hidden: _,
    } in fields
    {
        refuse_if(name.is_empty(), "a custom field has no name")?;
        refuse_if(
            broken(name),
            "the name of a custom field holds a line break",
        )?;
        refuse_if(
            broken(value),
            "the value of a custom field holds a line break",
        )?;
    }
    Ok(())
}

/// How many there are of what is limited in an item.
#[derive(Clone, Copy, Default)]
pub(crate) struct Counts {
    fields: usize,
    urls: usize,
}

impl Counts {
    pub fn of(item: &ItemV1) -> Self {
        Self {
            fields: item.fields.len(),
            urls: match &item.kind {
                ItemKind::Login { urls, .. } => urls.len(),
                ItemKind::Note => 0,
            },
        }
    }
}

/// The limits of an item that had `old` and is to have `new`. One stored before
/// there were limits may keep what it has over them, but not add to it.
pub(crate) fn check_counts(old: Counts, new: Counts) -> Result<(), CoreError> {
    if new.fields > MAX_ITEM_FIELDS.max(old.fields) {
        return Err(CoreError::InvalidInput(TOO_MANY_FIELDS));
    }
    if new.urls > MAX_ITEM_URLS.max(old.urls) {
        return Err(CoreError::InvalidInput(TOO_MANY_URLS));
    }
    Ok(())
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
                // Valid, with a marker that must not be shown.
                totp: Some(secret(
                    "otpauth://totp/SECRET-2?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
                )),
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

    /// Text that is hostile, but that the prompts accept.
    pub(crate) const HOSTILE: &str = "\u{202e}\u{2028}b\u{200b}\u{e0041}\u{85a}";

    fn reason(item: &ItemV1) -> Option<&'static str> {
        match check_item(item) {
            Ok(()) => None,
            Err(CoreError::InvalidInput(reason)) => Some(reason),
            Err(error) => panic!("{error:?}"),
        }
    }

    #[test]
    fn check_item_accepts_all_the_prompts_accept() {
        let mut item = login();
        assert_eq!(reason(&item), None);
        // All that can be left empty.
        item.kind = ItemKind::Login {
            username: String::new(),
            password: secret(""),
            urls: vec![],
            totp: None,
        };
        item.notes = secret("");
        item.fields[0].value = secret("");
        assert_eq!(reason(&item), None);
        // Hostile text. Escape codes cannot be typed, but do no harm.
        for text in [HOSTILE, "\u{1b}[2J", "\t \u{b}x\u{85}y", "-"] {
            for totp in [
                "gezd gnbv gy3t qojq".to_owned(),
                format!("otpauth://totp/{text}?secret=GEZDGNBVGY3TQOJQ"),
            ] {
                let item = ItemV1 {
                    title: text.into(),
                    kind: ItemKind::Login {
                        username: text.into(),
                        password: secret(text),
                        urls: vec![text.into(); MAX_ITEM_URLS],
                        totp: Some(secret(&totp)),
                    },
                    // Only these have several lines.
                    notes: secret(&format!("{text}\n\r\n\t")),
                    fields: vec![
                        CustomField {
                            name: text.into(),
                            value: secret(text),
                            hidden: false,
                        };
                        MAX_ITEM_FIELDS
                    ],
                };
                assert_eq!(reason(&item), None, "{text:?}");
            }
        }
    }

    #[test]
    fn check_item_refuses_what_no_prompt_accepts() {
        type Change = fn(&mut ItemV1);
        fn set(item: &mut ItemV1, change: fn(&mut String, &mut String, &mut Vec<String>)) {
            let ItemKind::Login {
                username,
                password,
                urls,
                ..
            } = &mut item.kind
            else {
                panic!("not a login");
            };
            change(username, password, urls);
        }
        fn set_totp(item: &mut ItemV1, secret: &str) {
            if let ItemKind::Login { totp, .. } = &mut item.kind {
                *totp = Some(Zeroizing::new(secret.to_owned()));
            }
        }
        let cases: [(Change, &str); 13] = [
            (|i| i.title.clear(), "the title is empty"),
            (|i| i.title = " \u{2028}\t ".into(), "the title is empty"),
            (|i| i.title.push('\r'), "the title holds a line break"),
            (
                |i| set(i, |name, _, _| name.push('\n')),
                "the username holds a line break",
            ),
            (
                |i| set(i, |_, password, _| password.insert(0, '\n')),
                "the password holds a line break",
            ),
            (
                |i| set(i, |_, _, urls| urls.push("a\rb".into())),
                "a web address holds a line break",
            ),
            (|i| i.fields[1].name.clear(), "a custom field has no name"),
            (
                |i| i.fields[1].name.push('\n'),
                "the name of a custom field holds a line break",
            ),
            (
                |i| i.fields[1].value.push('\r'),
                "the value of a custom field holds a line break",
            ),
            (|i| set_totp(i, ""), "the TOTP secret is not valid"),
            (|i| set_totp(i, "SECRET-1"), "the TOTP secret is not valid"),
            (
                |i| i.fields = vec![i.fields[0].clone(); 201],
                "an item can have at most 200 custom fields",
            ),
            (
                |i| set(i, |_, _, urls| *urls = vec![String::new(); 101]),
                "an item can have at most 100 web addresses",
            ),
        ];
        for (n, (change, expected)) in cases.into_iter().enumerate() {
            let mut item = login();
            change(&mut item);
            assert_eq!(reason(&item), Some(expected), "{n}");
        }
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
