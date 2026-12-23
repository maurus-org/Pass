//! XChaCha20-Poly1305 authenticated encryption and unambiguous associated data.

use crate::{CryptoError, Key32, SecretBytes};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, Generate, KeyInit, Payload},
};

const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;

/// Associated data in its unambiguous encoding. Only [`aad`] can build one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Aad(Vec<u8>);

impl Aad {
    /// The encoded bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Builds associated data from a domain label and a list of fields.
///
/// The label and every part are each prefixed with their length (`u32`, big
/// endian), so different inputs can never produce the same bytes.
///
/// # Panics
/// If the label or a part is longer than `u32::MAX` bytes.
#[must_use]
pub fn aad(label: &str, parts: &[&[u8]]) -> Aad {
    let mut out = Vec::new();
    for field in std::iter::once(label.as_bytes()).chain(parts.iter().copied()) {
        let len = u32::try_from(field.len()).expect("AAD field longer than u32::MAX bytes");
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(field);
    }
    Aad(out)
}

/// Encrypts `plaintext`, authenticating it together with `aad`.
///
/// Returns `nonce (24 bytes) || ciphertext || tag`, with a fresh random nonce.
///
/// # Panics
/// If the operating system cannot provide randomness, or `plaintext` exceeds
/// the cipher's limit of about 256 GiB.
#[must_use]
pub fn seal(key: &Key32, aad: &Aad, plaintext: &[u8]) -> Vec<u8> {
    let nonce = XNonce::generate();
    let ciphertext = XChaCha20Poly1305::new(key.expose().into())
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: aad.as_bytes(),
            },
        )
        .expect("plaintext exceeds the XChaCha20-Poly1305 length limit");
    [nonce.as_slice(), &ciphertext].concat()
}

/// Verifies and decrypts the output of [`seal`].
///
/// # Errors
/// [`CryptoError::Decrypt`] if the input is too short, was modified, or was
/// sealed under a different key or `aad`.
pub fn open(key: &Key32, aad: &Aad, sealed: &[u8]) -> Result<SecretBytes, CryptoError> {
    if sealed.len() < NONCE_LEN + TAG_LEN {
        return Err(CryptoError::Decrypt);
    }
    let (nonce, ciphertext) = sealed
        .split_first_chunk::<NONCE_LEN>()
        .ok_or(CryptoError::Decrypt)?;
    XChaCha20Poly1305::new(key.expose().into())
        .decrypt(
            nonce.into(),
            Payload {
                msg: ciphertext,
                aad: aad.as_bytes(),
            },
        )
        .map(SecretBytes::new)
        .map_err(|_| CryptoError::Decrypt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CryptoError, Key32};

    fn context() -> Aad {
        aad("test/context", &[b"associated data"])
    }
    const PLAINTEXT: &[u8] = b"correct horse battery staple";

    fn assert_decrypt_error(key: &Key32, aad: &Aad, sealed: &[u8]) {
        assert!(matches!(open(key, aad, sealed), Err(CryptoError::Decrypt)));
    }

    #[test]
    fn seal_open_roundtrip() {
        let key = Key32::random();
        for plaintext in [&b""[..], PLAINTEXT] {
            let sealed = seal(&key, &context(), plaintext);
            assert_eq!(sealed.len(), 24 + plaintext.len() + 16);
            let opened = open(&key, &context(), &sealed).unwrap();
            assert_eq!(opened.expose(), plaintext);
            assert_eq!(opened.len(), plaintext.len());
            assert_eq!(opened.is_empty(), plaintext.is_empty());
        }
    }

    #[test]
    fn open_fails_wrong_key() {
        let sealed = seal(&Key32::from_bytes([1; 32]), &context(), PLAINTEXT);
        assert_decrypt_error(&Key32::from_bytes([2; 32]), &context(), &sealed);
    }

    #[test]
    fn open_fails_wrong_aad() {
        let key = Key32::random();
        let sealed = seal(&key, &context(), PLAINTEXT);
        assert_decrypt_error(&key, &aad("test/context", &[b"other data"]), &sealed);
        assert_decrypt_error(&key, &aad("", &[]), &sealed);
    }

    #[test]
    fn open_fails_flipped_bit() {
        let key = Key32::random();
        let sealed = seal(&key, &context(), b"x");
        for byte in 0..sealed.len() {
            for bit in 0..8 {
                let mut tampered = sealed.clone();
                tampered[byte] ^= 1 << bit;
                assert_decrypt_error(&key, &context(), &tampered);
            }
        }
    }

    #[test]
    fn open_fails_truncated() {
        let key = Key32::random();
        let sealed = seal(&key, &context(), PLAINTEXT);
        for len in [0, 23, 24, 39] {
            assert_decrypt_error(&key, &context(), &sealed[..len]);
        }
        // No prefix of a valid message may open (or panic).
        for len in 0..sealed.len() {
            assert_decrypt_error(&key, &context(), &sealed[..len]);
        }
    }

    #[test]
    fn aad_is_unambiguous() {
        assert_ne!(aad("l", &[b"ab", b"c"]), aad("l", &[b"a", b"bc"]));
        assert_ne!(aad("ab", &[b"c"]), aad("a", &[b"bc"]));
        assert_ne!(aad("l", &[]), aad("l", &[b""]));
    }

    #[test]
    fn aad_encoding_is_stable() {
        assert_eq!(
            aad("lb", &[&b"abc"[..], &[]]).as_bytes(),
            b"\0\0\0\x02lb\0\0\0\x03abc\0\0\0\0"
        );
    }

    #[test]
    fn opened_debug_is_redacted() {
        let key = Key32::random();
        let sealed = seal(&key, &context(), b"hunter2");
        let debug = format!("{:?}", open(&key, &context(), &sealed));
        assert_eq!(debug, "Ok(SecretBytes([REDACTED]))");
    }

    #[test]
    fn key_debug_is_redacted() {
        assert_eq!(format!("{:?}", Key32::random()), "Key32([REDACTED])");
    }

    #[test]
    fn key_exposes_its_bytes() {
        assert_eq!(Key32::from_bytes([7; 32]).expose(), &[7; 32]);
        assert_ne!(Key32::random().expose(), Key32::random().expose());
    }

    #[test]
    fn nonces_differ() {
        let key = Key32::random();
        let first = seal(&key, &context(), PLAINTEXT);
        let second = seal(&key, &context(), PLAINTEXT);
        assert_ne!(first[..24], second[..24]);
        assert_ne!(first, second);
    }

    #[test]
    fn error_messages_carry_no_detail() {
        let generic = "decryption or verification failed";
        assert_eq!(CryptoError::Decrypt.to_string(), generic);
        assert_eq!(CryptoError::BadSignature.to_string(), generic);
        assert_eq!(CryptoError::InvalidParams.to_string(), "invalid parameters");
        assert_eq!(CryptoError::InvalidEncoding.to_string(), "invalid encoding");
        let _: &dyn std::error::Error = &CryptoError::Decrypt;
    }
}
