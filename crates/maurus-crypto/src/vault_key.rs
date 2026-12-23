//! Vault keys, their per-member HPKE wraps and signed grants (spec §7.3), and
//! the sealed vault metadata.
//!
//! A `VaultKey` knows the vault and version it belongs to, so every seal and
//! open under it binds that context without the caller restating it.

use std::fmt;

use hkdf::Hkdf;
use hpke::{
    Deserializable, Kem as KemTrait, OpModeR, OpModeS, Serializable, aead::ChaCha20Poly1305,
    kdf::HkdfSha256, kem::X25519HkdfSha256,
};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    AccountKeys, CryptoError, Key32, PublicIdentity, SecretBytes, aad, open, padding, seal, verify,
};

type Kem = X25519HkdfSha256;

const WRAP_LABEL: &str = "maurus/vault-key-wrap/v1";
const VAULT_META_LABEL: &str = "maurus/vault-meta/v1";
const COMMIT_LABEL: &str = "maurus/vault-key-commit/v1";

/// The signature label of a vault key grant.
pub const GRANT_SIG_LABEL: &str = "maurus/sig/vault-key-grant/v1";

const ENCAPPED_LEN: usize = 32;
const KEY_LEN: usize = 32;
const TAG_LEN: usize = 16;
/// Length of a wrap: `encapped_key || ciphertext(key) || tag`.
const WRAPPED_LEN: usize = ENCAPPED_LEN + KEY_LEN + TAG_LEN;

/// A vault's symmetric key at one version, bound to its vault. A rotation
/// adds a new version.
///
/// It cannot be cloned, and `Debug` does not print the key.
pub struct VaultKey {
    vault_id: [u8; 16],
    version: u32,
    key: Key32,
}

impl VaultKey {
    /// Generates a random key for `vault_id` at `version`.
    ///
    /// # Panics
    /// If the operating system cannot provide randomness.
    #[must_use]
    pub fn generate(vault_id: [u8; 16], version: u32) -> Self {
        Self {
            vault_id,
            version,
            key: Key32::random(),
        }
    }

    /// A vault key from known bytes, for tests that need one key in two
    /// contexts.
    #[cfg(test)]
    pub(crate) fn from_parts_for_tests(vault_id: [u8; 16], version: u32, key: &[u8; 32]) -> Self {
        Self {
            vault_id,
            version,
            key: Key32::from_bytes(*key),
        }
    }

    /// The vault this key belongs to.
    #[must_use]
    pub fn vault_id(&self) -> &[u8; 16] {
        &self.vault_id
    }

    /// The key version.
    #[must_use]
    pub fn version(&self) -> u32 {
        self.version
    }

    /// The symmetric key, for sealing inside this crate.
    pub(crate) fn key(&self) -> &Key32 {
        &self.key
    }

    /// A public commitment to this key in its context:
    /// `HKDF-SHA256(salt = none, ikm = key, info = aad("maurus/vault-key-commit/v1", [vault_id, version_be]))`,
    /// 32 bytes.
    ///
    /// The granter signs it (see [`Grant`]), and [`VaultKey::unwrap`] checks
    /// it, so an unwrapped key always matches the commitment in its verified
    /// grant. ChaCha20-Poly1305 alone does not commit to its key.
    ///
    /// This alone does not make all members hold the same key: a Manage
    /// holder can still issue self-consistent grants with different keys
    /// (and commitments) for one vault and version. Members agree on one key
    /// only if clients also enforce a single commitment per (vault, version),
    /// recorded once in the signed vault log (Task 7).
    /// HKDF is used rather than a bare HMAC to avoid a new dependency; with a
    /// 32-byte `ikm` it is HMAC-SHA256 over the info under an HMAC-derived key.
    #[must_use]
    pub fn commitment(&self) -> [u8; 32] {
        commitment_of(&self.key, &self.vault_id, self.version)
    }

    /// Wraps this key to `recipient`'s X25519 public key with HPKE base mode
    /// (DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305).
    ///
    /// The HPKE `info` is `aad("maurus/vault-key-wrap/v1", [vault_id,
    /// member_id, version_be])`; the HPKE AAD is empty. Returns
    /// `encapped_key (32 bytes) || ciphertext (48 bytes)`.
    ///
    /// Returns a `Result` (the plan said `Vec<u8>`): a recipient key of low
    /// order would give an all-zero shared secret and is refused.
    ///
    /// # Errors
    /// [`CryptoError::Decrypt`] if HPKE refuses the recipient key.
    ///
    /// # Panics
    /// If the operating system cannot provide randomness for the ephemeral
    /// key.
    pub fn wrap_for(
        &self,
        member_id: &[u8; 16],
        recipient: &PublicIdentity,
    ) -> Result<Vec<u8>, CryptoError> {
        let pk = <Kem as KemTrait>::PublicKey::from_bytes(&recipient.x25519)
            .map_err(|_| CryptoError::Decrypt)?;
        // The DH step fails on an all-zero shared secret, so a low-order
        // recipient key is refused here (RFC 9180 §7.1.4).
        let (encapped, ciphertext) = hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, Kem>(
            &OpModeS::Base,
            &pk,
            wrap_info(&self.vault_id, member_id, self.version).as_bytes(),
            self.key.expose(),
            &[],
        )
        .map_err(|_| CryptoError::Decrypt)?;
        Ok([encapped.to_bytes().as_slice(), &ciphertext].concat())
    }

    /// Opens a wrap made by [`VaultKey::wrap_for`] for `me`, and checks the
    /// key against `expected_commitment`, taken from the verified grant.
    ///
    /// # Errors
    /// [`CryptoError::Decrypt`] if the wrap is malformed, was modified, was
    /// made for another recipient, vault, member or version, or holds a key
    /// that does not match `expected_commitment`.
    pub fn unwrap(
        me: &AccountKeys,
        vault_id: &[u8; 16],
        member_id: &[u8; 16],
        version: u32,
        wrapped: &[u8],
        expected_commitment: &[u8; 32],
    ) -> Result<Self, CryptoError> {
        if wrapped.len() != WRAPPED_LEN {
            return Err(CryptoError::Decrypt);
        }
        let (encapped, ciphertext) = wrapped.split_at(ENCAPPED_LEN);
        let encapped = <Kem as KemTrait>::EncappedKey::from_bytes(encapped)
            .map_err(|_| CryptoError::Decrypt)?;
        // hpke's own key type; it wipes its copy when dropped.
        let sk = <Kem as KemTrait>::PrivateKey::from_bytes(me.x25519_secret().as_bytes())
            .map_err(|_| CryptoError::Decrypt)?;
        let plaintext = Zeroizing::new(
            hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, Kem>(
                &OpModeR::Base,
                &sk,
                &encapped,
                wrap_info(vault_id, member_id, version).as_bytes(),
                ciphertext,
                &[],
            )
            .map_err(|_| CryptoError::Decrypt)?,
        );
        let bytes: &[u8; KEY_LEN] = plaintext
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::Decrypt)?;
        let mut key = Key32::zeroed();
        key.expose_mut().copy_from_slice(bytes);
        // On mismatch `key` is dropped here and wipes itself.
        let actual = commitment_of(&key, vault_id, version);
        if !bool::from(actual.ct_eq(expected_commitment)) {
            return Err(CryptoError::Decrypt);
        }
        Ok(Self {
            vault_id: *vault_id,
            version,
            key,
        })
    }
}

impl fmt::Debug for VaultKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultKey")
            .field("vault_id", &self.vault_id)
            .field("version", &self.version)
            .field("key", &format_args!("[REDACTED]"))
            .finish()
    }
}

impl Zeroize for VaultKey {
    fn zeroize(&mut self) {
        self.key.zeroize();
    }
}

// The `Key32` field wipes itself when dropped.
impl ZeroizeOnDrop for VaultKey {}

fn commitment_of(key: &Key32, vault_id: &[u8; 16], version: u32) -> [u8; 32] {
    let info = aad(COMMIT_LABEL, &[vault_id, &version.to_be_bytes()]);
    let mut out = [0u8; 32];
    Hkdf::<Sha256>::new(None, key.expose())
        .expand(info.as_bytes(), &mut out)
        .expect("32-byte HKDF-Expand never fails");
    out
}

/// The HPKE `info` of a wrap: binds vault, member and key version.
fn wrap_info(vault_id: &[u8; 16], member_id: &[u8; 16], version: u32) -> crate::Aad {
    aad(WRAP_LABEL, &[vault_id, member_id, &version.to_be_bytes()])
}

/// The fields of a vault key grant (spec §7.3) that the granter signs.
///
/// A struct rather than separate arguments (the plan's `sign_grant` took
/// them one by one): with the recipient key and commitment added there are
/// too many to pass positionally without mixing them up.
#[derive(Debug, Clone, Copy)]
pub struct Grant<'a> {
    /// The vault.
    pub vault_id: &'a [u8; 16],
    /// The vault key version.
    pub version: u32,
    /// The member receiving the key.
    pub member_id: &'a [u8; 16],
    /// The member's public identity; its X25519 key is the one wrapped to.
    pub recipient: &'a PublicIdentity,
    /// The access level granted.
    pub level: u8,
    /// [`VaultKey::commitment`] of the wrapped key.
    pub commitment: &'a [u8; 32],
    /// The output of [`VaultKey::wrap_for`].
    pub wrapped: &'a [u8],
}

impl Grant<'_> {
    /// Signs with `parts = [vault_id, version_be, member_id, recipient_x25519,
    /// [level], commitment, wrapped]`.
    fn with_parts<R>(&self, f: impl FnOnce(&[&[u8]]) -> R) -> R {
        f(&[
            self.vault_id,
            &self.version.to_be_bytes(),
            self.member_id,
            &self.recipient.x25519,
            &[self.level],
            self.commitment,
            self.wrapped,
        ])
    }
}

/// Signs a vault key grant: the granter vouches that `member_id`, with
/// X25519 key `recipient`, holds `level` on the vault, with this `wrapped`
/// key whose commitment is `commitment`.
#[must_use]
pub fn sign_grant(granter: &AccountKeys, grant: &Grant<'_>) -> [u8; 64] {
    grant.with_parts(|parts| granter.sign(GRANT_SIG_LABEL, parts))
}

/// Verifies a signature made by [`sign_grant`].
///
/// # Errors
/// [`CryptoError::BadSignature`] if the signature does not match `granter`
/// and every field.
pub fn verify_grant(
    granter: &PublicIdentity,
    grant: &Grant<'_>,
    sig: &[u8; 64],
) -> Result<(), CryptoError> {
    grant.with_parts(|parts| verify(granter, GRANT_SIG_LABEL, parts, sig))
}

fn vault_meta_aad(vk: &VaultKey) -> crate::Aad {
    aad(VAULT_META_LABEL, &[&vk.vault_id, &vk.version.to_be_bytes()])
}

/// Pads and seals vault metadata (such as its name) under the vault key.
///
/// AAD = `"maurus/vault-meta/v1" | vault_id | version`, both from `vk`.
///
/// # Panics
/// If `plaintext` is longer than `u32::MAX` bytes.
#[must_use]
pub fn seal_vault_meta(vk: &VaultKey, plaintext: &[u8]) -> Vec<u8> {
    let padded = padding::pad(plaintext);
    seal(&vk.key, &vault_meta_aad(vk), &padded)
}

/// Opens vault metadata sealed by [`seal_vault_meta`] and removes the padding.
///
/// # Errors
/// [`CryptoError::Decrypt`] if the input was modified, sealed under another
/// key, vault or key version, or is not canonically padded.
pub fn open_vault_meta(vk: &VaultKey, sealed: &[u8]) -> Result<SecretBytes, CryptoError> {
    let padded = open(&vk.key, &vault_meta_aad(vk), sealed)?;
    let data = padding::unpad(padded.expose()).map_err(|_| CryptoError::Decrypt)?;
    Ok(SecretBytes::new(data.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const VAULT: [u8; 16] = [1; 16];
    const MEMBER: [u8; 16] = [2; 16];
    const LEVEL: u8 = 2;

    struct Fixture {
        me: AccountKeys,
        vk: VaultKey,
        wrapped: Vec<u8>,
        commit: [u8; 32],
    }

    fn fixture() -> Fixture {
        let me = AccountKeys::generate();
        let vk = VaultKey::generate(VAULT, 3);
        let wrapped = vk.wrap_for(&MEMBER, &me.public()).unwrap();
        let commit = vk.commitment();
        Fixture {
            me,
            vk,
            wrapped,
            commit,
        }
    }

    fn hex<const N: usize>(s: &str) -> [u8; N] {
        std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
    }

    /// X25519 points of small order, and non-canonical encodings of them.
    fn low_order_points() -> Vec<[u8; 32]> {
        let mut one = [0; 32];
        one[0] = 1;
        let mut points = vec![[0; 32], one];
        for h in [
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        ] {
            points.push(hex(h));
        }
        points
    }

    fn assert_decrypt<T: fmt::Debug>(result: Result<T, CryptoError>) {
        assert!(matches!(result, Err(CryptoError::Decrypt)), "{result:?}");
    }

    #[test]
    fn wrap_unwrap_roundtrip() {
        let f = fixture();
        assert_eq!(f.wrapped.len(), 32 + 32 + 16);
        let opened = VaultKey::unwrap(&f.me, &VAULT, &MEMBER, 3, &f.wrapped, &f.commit).unwrap();
        assert_eq!(opened.version(), 3);
        assert_eq!(opened.vault_id(), &VAULT);
        assert_eq!(opened.key.expose(), f.vk.key.expose());
    }

    #[test]
    fn wraps_are_randomized() {
        let f = fixture();
        let second = f.vk.wrap_for(&MEMBER, &f.me.public()).unwrap();
        assert_ne!(f.wrapped[..32], second[..32]);
        assert_ne!(f.wrapped, second);
    }

    #[test]
    fn generated_keys_differ() {
        assert_ne!(
            VaultKey::generate(VAULT, 1).key.expose(),
            VaultKey::generate(VAULT, 1).key.expose()
        );
    }

    #[test]
    fn unwrap_fails_for_other_recipient() {
        let f = fixture();
        let other = AccountKeys::generate();
        assert_decrypt(VaultKey::unwrap(
            &other, &VAULT, &MEMBER, 3, &f.wrapped, &f.commit,
        ));
    }

    #[test]
    fn unwrap_fails_wrong_vault_id() {
        let f = fixture();
        // Even with the commitment computed for the claimed context, the HPKE
        // info no longer matches.
        let claimed = VaultKey::from_parts_for_tests([9; 16], 3, f.vk.key.expose()).commitment();
        assert_decrypt(VaultKey::unwrap(
            &f.me, &[9; 16], &MEMBER, 3, &f.wrapped, &claimed,
        ));
    }

    #[test]
    fn unwrap_fails_wrong_member_id() {
        let f = fixture();
        assert_decrypt(VaultKey::unwrap(
            &f.me, &VAULT, &[9; 16], 3, &f.wrapped, &f.commit,
        ));
    }

    #[test]
    fn unwrap_fails_wrong_version() {
        let f = fixture();
        for version in [2, 4] {
            let claimed =
                VaultKey::from_parts_for_tests(VAULT, version, f.vk.key.expose()).commitment();
            assert_decrypt(VaultKey::unwrap(
                &f.me, &VAULT, &MEMBER, version, &f.wrapped, &claimed,
            ));
        }
    }

    #[test]
    fn unwrap_fails_tampered_or_truncated() {
        let f = fixture();
        let open = |w: &[u8]| VaultKey::unwrap(&f.me, &VAULT, &MEMBER, 3, w, &f.commit);
        for byte in 0..f.wrapped.len() {
            let mut tampered = f.wrapped.clone();
            tampered[byte] ^= 0x01;
            assert_decrypt(open(&tampered));
        }
        for len in 0..f.wrapped.len() {
            assert_decrypt(open(&f.wrapped[..len]));
        }
        let mut extended = f.wrapped.clone();
        extended.push(0);
        assert_decrypt(open(&extended));
    }

    #[test]
    fn unwrap_rejects_commitment_mismatch() {
        // The wrapped key must match the commitment in the grant: a wrap of
        // K2 is refused against K1's commitment. (Keeping members on one key
        // per vault version also needs the vault log's single commitment per
        // (vault, version), Task 7; a granter could otherwise sign K2's.)
        let me = AccountKeys::generate();
        let k1 = VaultKey::generate(VAULT, 3);
        let k2 = VaultKey::generate(VAULT, 3);
        let wrapped = k2.wrap_for(&MEMBER, &me.public()).unwrap();
        assert_decrypt(VaultKey::unwrap(
            &me,
            &VAULT,
            &MEMBER,
            3,
            &wrapped,
            &k1.commitment(),
        ));
        assert!(VaultKey::unwrap(&me, &VAULT, &MEMBER, 3, &wrapped, &k2.commitment()).is_ok());
    }

    #[test]
    fn commitment_is_deterministic_and_key_specific() {
        let vk = VaultKey::generate(VAULT, 3);
        let same = VaultKey::from_parts_for_tests(VAULT, 3, vk.key.expose());
        assert_eq!(vk.commitment(), same.commitment());
        assert_ne!(vk.commitment(), VaultKey::generate(VAULT, 3).commitment());
        let other_vault = VaultKey::from_parts_for_tests([9; 16], 3, vk.key.expose());
        let other_version = VaultKey::from_parts_for_tests(VAULT, 4, vk.key.expose());
        assert_ne!(vk.commitment(), other_vault.commitment());
        assert_ne!(vk.commitment(), other_version.commitment());
        // Pinned construction.
        let info = aad("maurus/vault-key-commit/v1", &[&VAULT, &3u32.to_be_bytes()]);
        let mut expected = [0u8; 32];
        Hkdf::<Sha256>::new(None, vk.key.expose())
            .expand(info.as_bytes(), &mut expected)
            .unwrap();
        assert_eq!(vk.commitment(), expected);
    }

    #[test]
    fn wrap_to_low_order_key_fails() {
        // Each gives an all-zero shared secret, which HPKE must refuse.
        let vk = VaultKey::generate(VAULT, 1);
        for x25519 in low_order_points() {
            let recipient = PublicIdentity {
                x25519,
                ed25519: AccountKeys::generate().public().ed25519,
            };
            assert_decrypt(vk.wrap_for(&MEMBER, &recipient));
        }
    }

    #[test]
    fn unwrap_rejects_low_order_encapped_key() {
        let f = fixture();
        for point in low_order_points() {
            let mut wrapped = f.wrapped.clone();
            wrapped[..32].copy_from_slice(&point);
            assert_decrypt(VaultKey::unwrap(
                &f.me, &VAULT, &MEMBER, 3, &wrapped, &f.commit,
            ));
        }
    }

    #[test]
    fn wrap_info_encoding_is_pinned() {
        let f = fixture();
        let info = aad(
            "maurus/vault-key-wrap/v1",
            &[&VAULT, &MEMBER, &3u32.to_be_bytes()],
        );
        let sk =
            <Kem as KemTrait>::PrivateKey::from_bytes(f.me.x25519_secret().as_bytes()).unwrap();
        let enc = <Kem as KemTrait>::EncappedKey::from_bytes(&f.wrapped[..32]).unwrap();
        let plaintext = Zeroizing::new(
            hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, Kem>(
                &OpModeR::Base,
                &sk,
                &enc,
                info.as_bytes(),
                &f.wrapped[32..],
                &[],
            )
            .unwrap(),
        );
        assert_eq!(plaintext.as_slice(), f.vk.key.expose());
    }

    fn grant<'a>(f: &'a Fixture, recipient: &'a PublicIdentity) -> Grant<'a> {
        Grant {
            vault_id: &VAULT,
            version: 3,
            member_id: &MEMBER,
            recipient,
            level: LEVEL,
            commitment: &f.commit,
            wrapped: &f.wrapped,
        }
    }

    #[test]
    fn grant_signature_roundtrip() {
        let f = fixture();
        let recipient = f.me.public();
        let granter = AccountKeys::generate();
        let g = grant(&f, &recipient);
        let sig = sign_grant(&granter, &g);
        verify_grant(&granter.public(), &g, &sig).unwrap();
        // The signed message is the labeled, length-prefixed encoding.
        let parts: [&[u8]; 7] = [
            &VAULT,
            &3u32.to_be_bytes(),
            &MEMBER,
            &recipient.x25519,
            &[LEVEL],
            &f.commit,
            &f.wrapped,
        ];
        verify(&granter.public(), GRANT_SIG_LABEL, &parts, &sig).unwrap();
        // Other fields, other signer.
        let pk = granter.public();
        let bad = Err(CryptoError::BadSignature);
        let vault = Grant {
            vault_id: &[9; 16],
            ..g
        };
        assert_eq!(verify_grant(&pk, &vault, &sig), bad);
        let version = Grant { version: 4, ..g };
        assert_eq!(verify_grant(&pk, &version, &sig), bad);
        let member = Grant {
            member_id: &[9; 16],
            ..g
        };
        assert_eq!(verify_grant(&pk, &member, &sig), bad);
        let other = AccountKeys::generate().public();
        assert_eq!(verify_grant(&other, &g, &sig), bad);
    }

    #[test]
    fn grant_signature_rejects_changed_level() {
        let f = fixture();
        let recipient = f.me.public();
        let g = grant(&f, &recipient);
        let sig = sign_grant(&f.me, &g);
        let changed = Grant {
            level: LEVEL + 1,
            ..g
        };
        assert_eq!(
            verify_grant(&f.me.public(), &changed, &sig),
            Err(CryptoError::BadSignature)
        );
    }

    #[test]
    fn grant_signature_rejects_changed_wrapped() {
        let f = fixture();
        let recipient = f.me.public();
        let g = grant(&f, &recipient);
        let sig = sign_grant(&f.me, &g);
        let mut wrapped = f.wrapped.clone();
        wrapped[40] ^= 1;
        let changed = Grant {
            wrapped: &wrapped,
            ..g
        };
        assert_eq!(
            verify_grant(&f.me.public(), &changed, &sig),
            Err(CryptoError::BadSignature)
        );
    }

    #[test]
    fn grant_signature_rejects_changed_commitment() {
        let f = fixture();
        let recipient = f.me.public();
        let g = grant(&f, &recipient);
        let sig = sign_grant(&f.me, &g);
        let other = VaultKey::generate(VAULT, 3).commitment();
        let changed = Grant {
            commitment: &other,
            ..g
        };
        assert_eq!(
            verify_grant(&f.me.public(), &changed, &sig),
            Err(CryptoError::BadSignature)
        );
    }

    #[test]
    fn grant_signature_rejects_changed_recipient() {
        let f = fixture();
        let recipient = f.me.public();
        let g = grant(&f, &recipient);
        let sig = sign_grant(&f.me, &g);
        let other = AccountKeys::generate().public();
        let changed = Grant {
            recipient: &other,
            ..g
        };
        assert_eq!(
            verify_grant(&f.me.public(), &changed, &sig),
            Err(CryptoError::BadSignature)
        );
    }

    #[test]
    fn vault_meta_roundtrip_and_binding() {
        let vk = VaultKey::generate(VAULT, 5);
        let sealed = seal_vault_meta(&vk, b"Team vault");
        assert_eq!(sealed.len(), 24 + 256 + 16);
        assert_eq!(
            open_vault_meta(&vk, &sealed).unwrap().expose(),
            b"Team vault"
        );
        // Same key bytes in another vault, or at another version.
        let other_vault = VaultKey::from_parts_for_tests([9; 16], 5, vk.key.expose());
        assert_decrypt(open_vault_meta(&other_vault, &sealed));
        let other_version = VaultKey::from_parts_for_tests(VAULT, 6, vk.key.expose());
        assert_decrypt(open_vault_meta(&other_version, &sealed));
        assert_decrypt(open_vault_meta(&VaultKey::generate(VAULT, 5), &sealed));
    }

    #[test]
    fn vault_meta_rejects_noncanonical_padding() {
        let vk = VaultKey::generate(VAULT, 5);
        let meta_aad = aad("maurus/vault-meta/v1", &[&VAULT, &5u32.to_be_bytes()]);
        let mut padded = vec![0u8; 256];
        padded[3] = 3;
        padded[4..7].copy_from_slice(b"abc");
        padded[255] = 1;
        let sealed = seal(&vk.key, &meta_aad, &padded);
        assert_decrypt(open_vault_meta(&vk, &sealed));
        padded[255] = 0;
        let sealed = seal(&vk.key, &meta_aad, &padded);
        assert_eq!(open_vault_meta(&vk, &sealed).unwrap().expose(), b"abc");
        // Wrong bucket size.
        padded.resize(512, 0);
        let sealed = seal(&vk.key, &meta_aad, &padded);
        assert_decrypt(open_vault_meta(&vk, &sealed));
    }

    #[test]
    fn vault_key_is_secret_type() {
        fn assert_zod<T: Zeroize + ZeroizeOnDrop>() {}
        assert_zod::<VaultKey>();
        let mut vk = VaultKey::generate([0xab; 16], 7);
        let debug = format!("{vk:?}");
        assert!(debug.contains("version: 7"), "{debug}");
        assert!(debug.contains("key: [REDACTED]"), "{debug}");
        assert!(!debug.contains(&format!("{:?}", vk.key.expose())));
        vk.zeroize();
        assert_eq!(vk.key.expose(), &[0; 32]);
    }
}
