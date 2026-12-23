//! Types that hold secret material.

use std::fmt;

use chacha20poly1305::aead::common::getrandom;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// A 256-bit secret key, wiped from memory when dropped.
///
/// The bytes live on the heap, so moving a `Key32` does not leave copies of the
/// key behind. It cannot be cloned or copied.
pub struct Key32(Box<Zeroizing<[u8; 32]>>);

impl Key32 {
    /// Generates a key from the operating system's random number generator.
    ///
    /// # Panics
    /// If the operating system cannot provide randomness.
    #[must_use]
    pub fn random() -> Self {
        // Filled in place: the key never passes through the stack.
        let mut key = Self::zeroed();
        getrandom::fill(key.expose_mut()).expect("operating system random number generator failed");
        key
    }

    /// Takes ownership of existing key bytes.
    ///
    /// Arrays are `Copy`: the caller must wipe any copy it still holds.
    #[must_use]
    pub fn from_bytes(mut bytes: [u8; 32]) -> Self {
        let mut key = Box::new(Zeroizing::new([0; 32]));
        key.copy_from_slice(&bytes);
        bytes.zeroize();
        Self(key)
    }

    /// Borrows the raw key bytes. Do not copy them into unprotected memory.
    #[must_use]
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }

    /// An all-zero key, to be filled in place through [`Key32::expose_mut`].
    pub(crate) fn zeroed() -> Self {
        Self(Box::new(Zeroizing::new([0; 32])))
    }

    /// Mutably borrows the key bytes, so derived keys can be written straight
    /// into their final heap location.
    pub(crate) fn expose_mut(&mut self) -> &mut [u8; 32] {
        &mut self.0
    }
}

impl fmt::Debug for Key32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key32([REDACTED])")
    }
}

impl Zeroize for Key32 {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

// The `Zeroizing` field wipes itself when dropped.
impl ZeroizeOnDrop for Key32 {}

/// Secret bytes of any length, such as decrypted plaintext, wiped when dropped.
///
/// It cannot be cloned or compared, and `Debug` does not print the contents.
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    pub(crate) fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Borrows the bytes. Do not copy them into unprotected memory.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    /// The number of bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there are no bytes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes([REDACTED])")
    }
}

impl Zeroize for SecretBytes {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

// The `Zeroizing` field wipes itself when dropped.
impl ZeroizeOnDrop for SecretBytes {}

#[cfg(test)]
mod tests {
    use zeroize::{Zeroize, ZeroizeOnDrop};

    use super::*;

    fn assert_zod<T: Zeroize + ZeroizeOnDrop>() {}

    #[test]
    fn secrets_are_zeroize_on_drop() {
        assert_zod::<Key32>();
        assert_zod::<SecretBytes>();
    }

    #[test]
    fn zeroize_wipes_secrets() {
        let mut key = Key32::from_bytes([7; 32]);
        key.zeroize();
        assert_eq!(key.expose(), &[0; 32]);

        let mut bytes = SecretBytes::new(vec![7; 8]);
        bytes.zeroize();
        assert!(bytes.is_empty());
    }
}
