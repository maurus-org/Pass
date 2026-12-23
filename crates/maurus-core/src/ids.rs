//! Random identifiers of vaults, items and accounts.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::CoreError;

/// A random 128-bit identifier. Not secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Id(pub [u8; 16]);

/// Identifies a vault.
pub type VaultId = Id;
/// Identifies an item.
pub type ItemId = Id;
/// Identifies an account.
pub type AccountId = Id;

impl Id {
    /// Generates an identifier from the operating system's random number
    /// generator.
    ///
    /// # Panics
    /// If the operating system cannot provide randomness.
    #[must_use]
    pub fn random() -> Self {
        let mut bytes = [0; 16];
        getrandom::fill(&mut bytes).expect("operating system random number generator failed");
        Self(bytes)
    }

    /// Parses exactly 32 hexadecimal digits, in either case.
    ///
    /// # Errors
    /// [`CoreError::InvalidInput`] for anything else.
    pub fn parse_hex(hex: &str) -> Result<Self, CoreError> {
        const INVALID: CoreError = CoreError::InvalidInput("invalid id");

        let digit = |byte: u8| char::from(byte).to_digit(16).ok_or(INVALID);
        if hex.len() != 32 {
            return Err(INVALID);
        }
        let mut bytes = [0; 16];
        for (byte, pair) in bytes.iter_mut().zip(hex.as_bytes().chunks_exact(2)) {
            // Two hex digits are at most 255.
            *byte = (digit(pair[0])? * 16 + digit(pair[1])?) as u8;
        }
        Ok(Self(bytes))
    }
}

/// 32 lowercase hexadecimal digits.
impl fmt::Display for Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CoreError;

    #[test]
    fn id_hex_roundtrip_and_rejects_bad_input() {
        let id = Id::random();
        let hex = id.to_string();
        assert_eq!(hex.len(), 32);
        assert!(hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert_eq!(Id::parse_hex(&hex), Ok(id));
        assert_eq!(Id::parse_hex(&hex.to_uppercase()), Ok(id));
        assert_eq!(
            Id([0x0a; 16]).to_string(),
            "0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a"
        );

        let bad = [
            String::new(),
            "0".repeat(31),
            "0".repeat(33),
            "g".repeat(32),
            format!("+{}", "0".repeat(31)),
            "é".repeat(16),
        ];
        for input in bad {
            assert_eq!(
                Id::parse_hex(&input),
                Err(CoreError::InvalidInput("invalid id")),
                "{input:?}"
            );
        }
    }

    #[test]
    fn random_ids_differ() {
        assert_ne!(Id::random(), Id::random());
    }
}
