//! Cryptographic primitives and the key hierarchy of Maurus Pass. No I/O.
#![forbid(unsafe_code)]

#[cfg(all(feature = "test-util", not(debug_assertions)))]
compile_error!("test-util must never be enabled in a release build");

pub mod aead;
pub mod error;
pub mod identity;
pub mod kdf;
pub mod secret;
pub mod secret_key;

pub use aead::{Aad, aad, open, seal};
pub use error::CryptoError;
pub use identity::{AccountKeys, PublicIdentity, verify};
pub use kdf::{DerivedKeys, KdfParams, Salt, derive};
pub use secret::{Key32, SecretBytes};
pub use secret_key::SecretKey;

#[cfg(test)]
mod tests {
    #[test]
    fn workspace_builds() {
        // Passing means the workspace compiles and the test harness runs.
    }
}
