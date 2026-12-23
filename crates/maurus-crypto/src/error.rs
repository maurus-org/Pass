//! The error type of this crate.

use std::fmt;

/// Failure of a cryptographic operation.
///
/// Deliberately carries no detail, so an error can never leak secret data or
/// tell an attacker which check failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    /// Authenticated decryption failed.
    Decrypt,
    /// Parameters were rejected.
    InvalidParams,
    /// Input was not correctly encoded.
    InvalidEncoding,
    /// A signature did not verify.
    BadSignature,
    /// The memory for Argon2id could not be allocated. Reveals nothing: how
    /// much is needed follows from the public parameters.
    OutOfMemory,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Decrypt | Self::BadSignature => "decryption or verification failed",
            Self::InvalidParams => "invalid parameters",
            Self::InvalidEncoding => "invalid encoding",
            Self::OutOfMemory => "not enough memory",
        })
    }
}

impl std::error::Error for CryptoError {}
