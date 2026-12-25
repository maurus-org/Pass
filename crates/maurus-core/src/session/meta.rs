//! The plaintext of a vault's sealed metadata.
//!
//! Encoding, version 1: `0x01 | deleted (0 or 1) | name (UTF-8)`. Exactly one
//! encoding per value. The deletion flag lives here, under the signed
//! `meta_hash`, so that hiding a vault or bringing a deleted one back by
//! editing the database is detected.

use zeroize::Zeroizing;

use crate::CoreError;

const META_V1: u8 = 0x01;
/// The longest vault name, in bytes.
pub(crate) const MAX_NAME_LEN: usize = 256;

/// A vault's name and whether it is deleted.
pub(super) struct VaultMeta {
    pub name: String,
    pub deleted: bool,
}

impl VaultMeta {
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(2 + self.name.len()));
        out.push(META_V1);
        out.push(u8::from(self.deleted));
        out.extend_from_slice(self.name.as_bytes());
        out
    }

    /// Decodes stored metadata. The bytes were authenticated, but are refused
    /// unless they are exactly what [`VaultMeta::encode`] writes for a valid
    /// name.
    ///
    /// # Errors
    /// [`CoreError::UnsupportedVersion`] for an unknown version;
    /// [`CoreError::Integrity`] for anything else.
    pub fn decode(bytes: &[u8]) -> Result<VaultMeta, CoreError> {
        const MALFORMED: CoreError = CoreError::Integrity("vault metadata is malformed");
        let (deleted, name) = match bytes {
            [META_V1, deleted, name @ ..] => (deleted, name),
            [] | [META_V1] => return Err(MALFORMED),
            // It is what its author signed, so it is not damaged.
            _ => return Err(CoreError::UnsupportedVersion),
        };
        let deleted = match deleted {
            0 => false,
            1 => true,
            _ => return Err(MALFORMED),
        };
        let name = std::str::from_utf8(name).map_err(|_| MALFORMED)?;
        check_vault_name(name).map_err(|_| MALFORMED)?;
        Ok(VaultMeta {
            name: name.to_owned(),
            deleted,
        })
    }
}

/// Characters that reorder the text around them, which could make one vault
/// name look like another or disguise it in a prompt.
fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// Checks a vault name: 1 to 256 bytes, no control or bidirectional control
/// characters, no surrounding whitespace.
///
/// # Errors
/// [`CoreError::InvalidInput`] with what is wrong.
pub fn check_vault_name(name: &str) -> Result<(), CoreError> {
    let wrong = if name.is_empty() {
        "a vault name cannot be empty"
    } else if name.len() > MAX_NAME_LEN {
        "the vault name is too long: at most 256 bytes"
    } else if name.trim() != name {
        "a vault name cannot start or end with a space"
    } else if name.chars().any(|c| c.is_control() || is_bidi_control(c)) {
        "the vault name holds a character that is not allowed: a control or \
         text-direction character"
    } else {
        return Ok(());
    };
    Err(CoreError::InvalidInput(wrong))
}

/// Whether two vault names count as the same.
pub(super) fn same_name(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        for deleted in [false, true] {
            let meta = VaultMeta {
                name: "Personal".into(),
                deleted,
            };
            let decoded = VaultMeta::decode(&meta.encode()).unwrap();
            assert_eq!(decoded.name, "Personal");
            assert_eq!(decoded.deleted, deleted);
        }
    }

    #[test]
    fn decode_rejects_non_canonical() {
        for bad in [
            &b""[..],
            b"\x01",
            b"\x01\x00",
            b"\x01\x02name",
            b"\x01\x00\xff",
            b"\x01\x00 name",
            b"\x01\x00na\x07me",
        ] {
            let error = VaultMeta::decode(bad).err();
            assert!(matches!(error, Some(CoreError::Integrity(_))), "{bad:?}");
        }
        for unknown in [&b"\x00"[..], b"\x02", b"\x02\x00name", b"\xff\xff"] {
            let error = VaultMeta::decode(unknown).err();
            assert_eq!(error, Some(CoreError::UnsupportedVersion), "{unknown:?}");
        }
    }

    #[test]
    fn names() {
        assert!(check_vault_name("Work").is_ok());
        assert!(check_vault_name(&"x".repeat(256)).is_ok());
        for bad in ["", " Work", "Work ", "a\nb", "a\u{7}b", &"x".repeat(257)] {
            assert!(check_vault_name(bad).is_err(), "{bad:?}");
        }
        assert!(same_name("Work", "wORK"));
    }

    #[test]
    fn names_refuse_bidi_controls() {
        let bidi = ['\u{061C}', '\u{200E}', '\u{200F}']
            .into_iter()
            .chain('\u{202A}'..='\u{202E}')
            .chain('\u{2066}'..='\u{2069}');
        for c in bidi {
            assert!(check_vault_name(&format!("a{c}b")).is_err(), "{c:?}");
        }
        // Right-to-left letters themselves are fine.
        assert!(check_vault_name("\u{05E2}\u{05D1}\u{05D5}\u{05D3}\u{05D4}").is_ok());
    }
}
