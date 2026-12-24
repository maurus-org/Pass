//! Master password + Secret Key → `kek` and `auth_key` (spec §7.1).
//!
//! `ikm = Argon2id(NFC(password), salt, params)`, then
//! `prk = HKDF-Extract(SHA-256, salt = secret_key, ikm)`, and the two keys are
//! expanded from `prk` with distinct labels. The key of an export file is made
//! the same way from its passphrase, without a Secret Key.

use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20poly1305::aead::common::getrandom;
use hkdf::Hkdf;
use secrecy::{ExposeSecret, SecretString};
use sha2::Sha256;
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{CryptoError, Key32, SecretKey};

/// HKDF-Expand labels. Changing one changes every derived key.
const KEK_INFO: &[u8] = b"maurus/kek/v1";
const AUTH_INFO: &[u8] = b"maurus/auth/v1";
const EXPORT_INFO: &[u8] = b"maurus/export-key/v1";

/// Argon2id cost parameters. They are stored with the account, so they are
/// untrusted on read: [`KdfParams::validate`] enforces a floor and a ceiling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory in KiB.
    pub m_kib: u32,
    /// Number of passes.
    pub t: u32,
    /// Degree of parallelism (lanes).
    pub p: u32,
}

impl KdfParams {
    /// Parameters for new accounts: 256 MiB, 3 passes, 4 lanes.
    pub const DEFAULT: Self = Self {
        m_kib: 256 * 1024,
        t: 3,
        p: 4,
    };

    /// The weakest parameters ever accepted: 64 MiB, 3 passes, 1 lane.
    pub const MINIMUM: Self = Self {
        m_kib: 64 * 1024,
        t: 3,
        p: 1,
    };

    /// The most expensive parameters accepted: 4 GiB, 20 passes, 16 lanes.
    /// Stops a tampered file from locking the app up.
    pub const MAXIMUM: Self = Self {
        m_kib: 4 * 1024 * 1024,
        t: 20,
        p: 16,
    };

    /// Checks the parameters against [`KdfParams::MINIMUM`] and
    /// [`KdfParams::MAXIMUM`].
    ///
    /// # Errors
    /// [`CryptoError::InvalidParams`] if any value is out of range.
    pub fn validate(&self) -> Result<(), CryptoError> {
        let (min, max) = (Self::MINIMUM, Self::MAXIMUM);
        let in_range = (min.m_kib..=max.m_kib).contains(&self.m_kib)
            && (min.t..=max.t).contains(&self.t)
            && (min.p..=max.p).contains(&self.p);
        if in_range {
            Ok(())
        } else {
            Err(CryptoError::InvalidParams)
        }
    }

    /// Each field raised to at least the one in `other`: the field-wise
    /// maximum. Stored parameters can only be raised (spec §7.1), so a
    /// password change uses `stored.raised_to(&KdfParams::DEFAULT)`.
    #[must_use]
    pub fn raised_to(&self, other: &KdfParams) -> KdfParams {
        KdfParams {
            m_kib: self.m_kib.max(other.m_kib),
            t: self.t.max(other.t),
            p: self.p.max(other.p),
        }
    }
}

/// A per-account random salt for Argon2id. Not secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Salt(pub [u8; 16]);

impl Salt {
    /// Generates a salt from the operating system's random number generator.
    ///
    /// # Panics
    /// If the operating system cannot provide randomness.
    #[must_use]
    pub fn random() -> Self {
        let mut salt = [0; 16];
        getrandom::fill(&mut salt).expect("operating system random number generator failed");
        Self(salt)
    }
}

/// The two keys derived from the master password and the Secret Key.
#[derive(Debug)]
pub struct DerivedKeys {
    /// Encrypts the account private keys locally.
    pub kek: Key32,
    /// Reserved for server login (Phase 4). Never encrypts anything.
    pub auth_key: Key32,
}

impl Zeroize for DerivedKeys {
    fn zeroize(&mut self) {
        self.kek.zeroize();
        self.auth_key.zeroize();
    }
}

// Both fields wipe themselves when dropped.
impl ZeroizeOnDrop for DerivedKeys {}

/// Derives `kek` and `auth_key`.
///
/// Validates `params` before doing any work, then NFC-normalises the password,
/// runs Argon2id and splits the result with HKDF-SHA256 keyed by the Secret Key.
///
/// # Errors
/// [`CryptoError::InvalidParams`] if `params` is out of range;
/// [`CryptoError::OutOfMemory`] if the memory for Argon2id cannot be
/// allocated, which happens before any hashing.
pub fn derive(
    password: &SecretString,
    salt: &Salt,
    sk: &SecretKey,
    params: &KdfParams,
) -> Result<DerivedKeys, CryptoError> {
    let mut kek = Key32::zeroed();
    let mut auth_key = Key32::zeroed();
    derive_into(
        password,
        salt,
        params,
        Some(sk.expose()),
        &mut [(KEK_INFO, &mut kek), (AUTH_INFO, &mut auth_key)],
    )?;
    Ok(DerivedKeys { kek, auth_key })
}

/// Derives the key that seals an export file from its passphrase.
///
/// As [`derive()`], but without a Secret Key, so that the file can be opened on
/// any device: `HKDF-Extract` has no salt, and the label is the export's own.
/// The passphrase alone protects the file.
///
/// # Errors
/// As [`derive()`].
pub fn derive_export_key(
    passphrase: &SecretString,
    salt: &Salt,
    params: &KdfParams,
) -> Result<Key32, CryptoError> {
    let mut key = Key32::zeroed();
    derive_into(
        passphrase,
        salt,
        params,
        None,
        &mut [(EXPORT_INFO, &mut key)],
    )?;
    Ok(key)
}

/// The derivation behind every key made from a password: checks `params`,
/// normalises, runs Argon2id and HKDF-Extract with `hkdf_salt`, and expands
/// one key per label straight into its place.
fn derive_into(
    password: &SecretString,
    salt: &Salt,
    params: &KdfParams,
    hkdf_salt: Option<&[u8]>,
    keys: &mut [(&[u8], &mut Key32)],
) -> Result<(), CryptoError> {
    // Untrusted parameters are checked before any allocation or hashing.
    params.validate()?;

    let password = nfc(password.expose_secret());
    let mut ikm = Zeroizing::new([0u8; 32]);
    argon2id(password.as_bytes(), salt, params, &mut ikm)?;
    drop(password);

    let (mut prk, hkdf) = Hkdf::<Sha256>::extract(hkdf_salt, &ikm[..]);
    prk.as_mut_slice().zeroize();
    drop(ikm);

    for (info, key) in keys {
        // Expanding 32 bytes from SHA-256 cannot exceed the 255-block limit.
        hkdf.expand(info, key.expose_mut())
            .expect("32-byte HKDF-Expand never fails");
    }
    Ok(())
}

/// Unicode NFC normalisation, so the same password typed on different systems
/// gives the same bytes. Grows only into wiped buffers.
fn nfc(password: &str) -> Zeroizing<String> {
    // NFC expands UTF-8 text by at most 3x (UAX #15), so this normally never
    // reallocates; the growth path below exists only as a safeguard.
    let mut out = Zeroizing::new(String::with_capacity(password.len().saturating_mul(3)));
    for c in password.nfc() {
        if out.len() + c.len_utf8() > out.capacity() {
            let mut bigger = Zeroizing::new(String::with_capacity(
                out.capacity().saturating_mul(2).max(4),
            ));
            bigger.push_str(&out);
            // The old buffer is wiped as it drops.
            out = bigger;
        }
        out.push(c);
    }
    out
}

/// Argon2id v1.3, 32-byte output written into `out` (an out-parameter, so the
/// result is never copied through a return value).
///
/// The working memory is allocated here rather than by the `argon2` crate,
/// which frees its own blocks without wiping them; these blocks hold
/// password-derived state and are wiped on drop.
fn argon2id(
    password: &[u8],
    salt: &Salt,
    params: &KdfParams,
    out: &mut [u8; 32],
) -> Result<(), CryptoError> {
    let params = Params::new(params.m_kib, params.t, params.p, Some(32))
        .map_err(|_| CryptoError::InvalidParams)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let block_count = argon.params().block_count();
    let mut memory: Zeroizing<Vec<Block>> = Zeroizing::new(Vec::new());
    memory
        .try_reserve_exact(block_count)
        .map_err(|_| CryptoError::OutOfMemory)?;
    memory.resize(block_count, Block::new());

    argon
        .hash_password_into_with_memory(password, &salt.0, out, &mut memory[..])
        .map_err(|_| CryptoError::InvalidParams)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret_key::from_bytes;

    fn pw(s: &str) -> SecretString {
        SecretString::from(s)
    }

    fn keys(password: &str, salt: [u8; 16], sk: [u8; 16]) -> DerivedKeys {
        derive(
            &pw(password),
            &Salt(salt),
            &from_bytes(sk),
            &KdfParams::MINIMUM,
        )
        .unwrap()
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn assert_zod<T: Zeroize + ZeroizeOnDrop>() {}

    #[test]
    fn raised_to_takes_the_larger_of_each_field() {
        let weak = KdfParams {
            m_kib: 64 * 1024,
            t: 5,
            p: 1,
        };
        assert_eq!(
            weak.raised_to(&KdfParams::DEFAULT),
            KdfParams {
                m_kib: 256 * 1024,
                t: 5,
                p: 4
            }
        );
        assert_eq!(
            KdfParams::MAXIMUM.raised_to(&KdfParams::DEFAULT),
            KdfParams::MAXIMUM
        );
        assert_eq!(
            KdfParams::MINIMUM.raised_to(&KdfParams::MINIMUM),
            KdfParams::MINIMUM
        );
    }

    #[test]
    fn derived_keys_are_zeroize_on_drop() {
        assert_zod::<DerivedKeys>();
    }

    #[test]
    fn params_defaults_are_valid() {
        assert_eq!(KdfParams::DEFAULT.validate(), Ok(()));
        assert_eq!(KdfParams::MINIMUM.validate(), Ok(()));
        assert_eq!(KdfParams::MAXIMUM.validate(), Ok(()));
    }

    #[test]
    fn params_validate_rejects_below_floor() {
        let min = KdfParams::MINIMUM;
        for bad in [
            KdfParams {
                m_kib: 65535,
                ..min
            },
            KdfParams { t: 2, ..min },
            KdfParams { p: 0, ..min },
            KdfParams {
                m_kib: 0,
                t: 0,
                p: 0,
            },
        ] {
            assert_eq!(bad.validate(), Err(CryptoError::InvalidParams), "{bad:?}");
        }
    }

    #[test]
    fn params_validate_rejects_above_ceiling() {
        let max = KdfParams::MAXIMUM;
        for bad in [
            KdfParams {
                m_kib: 4_194_305,
                ..max
            },
            KdfParams { t: 21, ..max },
            KdfParams { p: 17, ..max },
            KdfParams {
                m_kib: u32::MAX,
                t: u32::MAX,
                p: u32::MAX,
            },
        ] {
            assert_eq!(bad.validate(), Err(CryptoError::InvalidParams), "{bad:?}");
        }
    }

    #[test]
    fn derive_rejects_invalid_params_before_work() {
        // A 4 TiB request would abort or take forever if it reached Argon2.
        let huge = KdfParams {
            m_kib: u32::MAX,
            t: 3,
            p: 1,
        };
        let weak = KdfParams {
            m_kib: 8,
            t: 1,
            p: 1,
        };
        for bad in [huge, weak] {
            let r = derive(&pw("x"), &Salt([0; 16]), &from_bytes([0; 16]), &bad);
            assert_eq!(r.err(), Some(CryptoError::InvalidParams));
        }
    }

    #[test]
    fn salt_random_differs() {
        assert_ne!(Salt::random(), Salt::random());
    }

    #[test]
    fn derive_is_deterministic() {
        let a = keys("hunter2", [3; 16], [4; 16]);
        let b = keys("hunter2", [3; 16], [4; 16]);
        assert_eq!(a.kek.expose(), b.kek.expose());
        assert_eq!(a.auth_key.expose(), b.auth_key.expose());
    }

    #[test]
    fn derive_differs_by_secret_key() {
        let a = keys("hunter2", [3; 16], [4; 16]);
        let b = keys("hunter2", [3; 16], [5; 16]);
        assert_ne!(a.kek.expose(), b.kek.expose());
        assert_ne!(a.auth_key.expose(), b.auth_key.expose());
    }

    #[test]
    fn derive_differs_by_salt() {
        let a = keys("hunter2", [3; 16], [4; 16]);
        let b = keys("hunter2", [6; 16], [4; 16]);
        assert_ne!(a.kek.expose(), b.kek.expose());
        assert_ne!(a.auth_key.expose(), b.auth_key.expose());
    }

    #[test]
    fn derive_nfc_equivalence() {
        let composed = keys("caf\u{00E9}", [3; 16], [4; 16]);
        let decomposed = keys("cafe\u{0301}", [3; 16], [4; 16]);
        assert_eq!(composed.kek.expose(), decomposed.kek.expose());
        assert_eq!(composed.auth_key.expose(), decomposed.auth_key.expose());
    }

    #[test]
    fn nfc_matches_reference_including_worst_case_expansion() {
        // U+1D160 (4 bytes) becomes 3 code points (12 bytes): the 3x bound.
        // U+FB2C is a composition exclusion that expands to 3 code points.
        for input in [
            "",
            "abc",
            "cafe\u{0301}",
            "\u{1D160}\u{1D160}",
            "\u{FB2C}x\u{0958}",
        ] {
            let reference: String = input.nfc().collect();
            assert_eq!(*nfc(input), reference, "{input:?}");
        }
    }

    #[test]
    fn kek_and_auth_key_differ() {
        let k = keys("hunter2", [3; 16], [4; 16]);
        assert_ne!(k.kek.expose(), k.auth_key.expose());
    }

    #[test]
    fn derive_test_vector() {
        // Produced independently by tools/vectors/derive.py
        // (argon2-cffi + pyca/cryptography).
        let k = keys("correct horse", [1; 16], [2; 16]);
        assert_eq!(
            hex(k.kek.expose()),
            "c49d4dfcaa543e5355f8672a450057a15482b80d659286ea3e214083a196d934"
        );
        assert_eq!(
            hex(k.auth_key.expose()),
            "2d916ccb196ff640632b25ce8b31cd6e4dd7f7cdcb0783165116c31a5713a0fe"
        );
    }

    #[test]
    fn derive_test_vector_multilane_nfc() {
        // Produced independently by tools/vectors/derive.py. Non-NFC input
        // (e + U+0301), 4 lanes, and memory that is not a power of two.
        let params = KdfParams {
            m_kib: 65536 + 8192,
            t: 4,
            p: 4,
        };
        let k = derive(
            &pw("cafe\u{0301}"),
            &Salt([3; 16]),
            &from_bytes([4; 16]),
            &params,
        )
        .unwrap();
        assert_eq!(
            hex(k.kek.expose()),
            "907e8be5875529e0ec21fa64191283ca839d4da07f6c3691759d5f9b62ce0ae6"
        );
        assert_eq!(
            hex(k.auth_key.expose()),
            "14127ca04d524f1fa83a091444eaebf3b70ccd17ec1f685577f9bdf824be3737"
        );
    }

    fn export_key(passphrase: &str, salt: [u8; 16]) -> Key32 {
        derive_export_key(&pw(passphrase), &Salt(salt), &KdfParams::MINIMUM).unwrap()
    }

    #[test]
    fn derive_export_key_test_vector() {
        // Produced independently by tools/vectors/export.py.
        assert_eq!(
            hex(export_key("correct horse", [1; 16]).expose()),
            "1b72558c884009b9a433bcf6598ccf189758d6ec5e488639b640d727dafe5943"
        );
    }

    #[test]
    fn derive_export_key_test_vector_multilane_nfc() {
        // Produced independently by tools/vectors/export.py. Input as in
        // `derive_test_vector_multilane_nfc`.
        let params = KdfParams {
            m_kib: 65536 + 8192,
            t: 4,
            p: 4,
        };
        let key = derive_export_key(&pw("cafe\u{0301}"), &Salt([3; 16]), &params).unwrap();
        assert_eq!(
            hex(key.expose()),
            "dbbe606d8087ac5e591bb7fbc1c5791b81b1596715555e351c1a98d22ea5ded7"
        );
    }

    #[test]
    fn export_key_differs_from_the_account_keys() {
        // HKDF treats no salt as 32 zero bytes, and a shorter salt is padded
        // with zeros: with an all-zero Secret Key only the labels differ.
        let account = keys("hunter2", [3; 16], [0; 16]);
        let export = export_key("hunter2", [3; 16]);
        assert_ne!(export.expose(), account.kek.expose());
        assert_ne!(export.expose(), account.auth_key.expose());
    }

    #[test]
    fn derive_export_key_rejects_invalid_params_before_work() {
        for bad in [
            KdfParams {
                m_kib: u32::MAX,
                t: 3,
                p: 1,
            },
            KdfParams {
                m_kib: 8,
                t: 1,
                p: 1,
            },
        ] {
            let r = derive_export_key(&pw("x"), &Salt([0; 16]), &bad);
            assert_eq!(r.err(), Some(CryptoError::InvalidParams));
        }
    }
}
