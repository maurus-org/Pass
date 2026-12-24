//! Cryptographic primitives and the key hierarchy of Maurus Pass. No I/O.
#![forbid(unsafe_code)]

#[cfg(all(feature = "test-util", not(debug_assertions)))]
compile_error!("test-util must never be enabled in a release build");

pub mod aead;
pub mod error;
pub mod identity;
pub mod item;
pub mod kdf;
mod padding;
pub mod secret;
pub mod secret_key;
pub mod vault_key;

pub use aead::{Aad, aad, open, seal};
pub use error::CryptoError;
pub use identity::{AccountKeys, PublicIdentity, verify};
pub use item::{ItemKey, open_content, open_item_key, seal_content, seal_item_key};
pub use kdf::{DerivedKeys, KdfParams, Salt, derive, derive_export_key};
pub use secret::{Key32, SecretBytes};
pub use secret_key::SecretKey;
pub use vault_key::{
    GRANT_SIG_LABEL, Grant, VaultKey, open_vault_meta, seal_vault_meta, sign_grant, verify_grant,
};

#[cfg(test)]
mod tests {
    #[test]
    fn workspace_builds() {
        // Passing means the workspace compiles and the test harness runs.
    }
}
