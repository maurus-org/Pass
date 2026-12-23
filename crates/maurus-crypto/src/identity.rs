//! Account identity: the X25519 and Ed25519 key pairs of a user (spec §7.2).
//!
//! The X25519 pair receives vault keys and the Ed25519 pair signs. The private
//! keys leave this module only sealed under `kek`, as 64 bytes: the X25519
//! secret followed by the Ed25519 seed.

use std::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::StaticSecret;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{CryptoError, Key32, aad, open, seal};

/// Domain labels. Changing one breaks stored accounts or verification codes.
const SEAL_LABEL: &str = "maurus/account-keys/v1";
const FINGERPRINT_LABEL: &str = "maurus/identity-fp/v1";
/// Every signature label starts with this, so that signature labels can never
/// collide with the labels of sealed data or other hashes.
const SIGNATURE_PREFIX: &str = "maurus/sig/";

// Fails to compile if a dalek type stops wiping itself, for instance because
// its `zeroize` feature was turned off.
const _: () = {
    const fn wipes_on_drop<T: ZeroizeOnDrop>() {}
    wipes_on_drop::<StaticSecret>();
    wipes_on_drop::<SigningKey>();
};

/// The public half of an account identity. Not secret.
///
/// A deserialized value is untrusted: nothing checks the keys until they are
/// used.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicIdentity {
    /// X25519 public key, to which vault keys are wrapped.
    pub x25519: [u8; 32],
    /// Ed25519 public key, which verifies this account's signatures.
    pub ed25519: [u8; 32],
}

impl PublicIdentity {
    /// SHA-256 over both public keys, for people to compare out of band.
    #[must_use]
    pub fn fingerprint(&self) -> [u8; 32] {
        let encoded = aad(FINGERPRINT_LABEL, &[&self.x25519, &self.ed25519]);
        Sha256::digest(encoded.as_bytes()).into()
    }
}

struct Secrets {
    x25519: StaticSecret,
    ed25519: SigningKey,
    public: PublicIdentity,
}

/// The private keys of an account, wiped from memory when dropped.
///
/// It cannot be cloned, and `Debug` does not print the keys. The keys live on
/// the heap, so moving an `AccountKeys` does not copy them.
///
/// After [`Zeroize::zeroize`] the keys are gone and [`public`](Self::public),
/// [`seal`](Self::seal) and [`sign`](Self::sign) panic, so a wiped value can
/// never sign with, or save, a key that anyone could guess.
pub struct AccountKeys(Option<Box<Secrets>>);

impl AccountKeys {
    /// Generates both key pairs from the operating system's random number
    /// generator.
    ///
    /// # Panics
    /// If the operating system cannot provide randomness.
    #[must_use]
    pub fn generate() -> Self {
        Self::from_secrets(Key32::random().expose(), Key32::random().expose())
    }

    fn from_secrets(x25519: &[u8; 32], ed25519: &[u8; 32]) -> Self {
        // `StaticSecret` takes its bytes by value, and both dalek types are
        // returned and moved into the box by value. Any of these moves may
        // leave a copy on the stack, which safe code cannot wipe.
        let x25519 = StaticSecret::from(*x25519);
        let ed25519 = SigningKey::from_bytes(ed25519);
        let public = PublicIdentity {
            x25519: x25519_dalek::PublicKey::from(&x25519).to_bytes(),
            ed25519: ed25519.verifying_key().to_bytes(),
        };
        Self(Some(Box::new(Secrets {
            x25519,
            ed25519,
            public,
        })))
    }

    fn secrets(&self) -> &Secrets {
        self.0.as_ref().expect("account keys used after zeroize")
    }

    /// The X25519 private key, for opening vault key wraps inside this crate.
    pub(crate) fn x25519_secret(&self) -> &StaticSecret {
        &self.secrets().x25519
    }

    /// The matching public keys.
    ///
    /// # Panics
    /// If the keys were zeroized.
    #[must_use]
    pub fn public(&self) -> PublicIdentity {
        self.secrets().public.clone()
    }

    /// Seals the private keys under `kek`, bound to `account_id`.
    ///
    /// # Panics
    /// If the keys were zeroized, or the operating system cannot provide
    /// randomness.
    #[must_use]
    pub fn seal(&self, kek: &Key32, account_id: &[u8; 16]) -> Vec<u8> {
        let secrets = self.secrets();
        let mut plaintext = Zeroizing::new([0u8; 64]);
        plaintext[..32].copy_from_slice(secrets.x25519.as_bytes());
        plaintext[32..].copy_from_slice(secrets.ed25519.as_bytes());
        seal(kek, &aad(SEAL_LABEL, &[account_id]), &*plaintext)
    }

    /// Opens the output of [`AccountKeys::seal`].
    ///
    /// The result is only as trustworthy as `kek`: a caller holding stored
    /// public keys must compare them with [`AccountKeys::public`].
    ///
    /// # Errors
    /// [`CryptoError::Decrypt`] if `sealed` was modified, was sealed under a
    /// different key or account, or does not hold exactly 64 bytes.
    pub fn unseal(kek: &Key32, account_id: &[u8; 16], sealed: &[u8]) -> Result<Self, CryptoError> {
        let opened = open(kek, &aad(SEAL_LABEL, &[account_id]), sealed)?;
        let (x25519, ed25519) = opened
            .expose()
            .split_first_chunk::<32>()
            .ok_or(CryptoError::Decrypt)?;
        let ed25519 = ed25519.try_into().map_err(|_| CryptoError::Decrypt)?;
        Ok(Self::from_secrets(x25519, ed25519))
    }

    /// Signs a label and a list of fields with the Ed25519 key.
    ///
    /// The signed message is exactly the [`aad`] encoding of `label` and
    /// `parts`, so a signature cannot be replayed under another label or with
    /// the fields split differently. Each kind of statement needs its own
    /// label, starting with `maurus/sig/`.
    ///
    /// # Panics
    /// If `label` does not start with `maurus/sig/`, the keys were zeroized,
    /// or the label or a part is longer than `u32::MAX` bytes.
    #[must_use]
    pub fn sign(&self, label: &str, parts: &[&[u8]]) -> [u8; 64] {
        assert!(
            label.starts_with(SIGNATURE_PREFIX),
            "signature labels must start with {SIGNATURE_PREFIX}"
        );
        let message = aad(label, parts);
        self.secrets().ed25519.sign(message.as_bytes()).to_bytes()
    }
}

/// Decodes an Ed25519 public key, accepting only the canonical encoding of a
/// point without a torsion component.
fn verifying_key(encoded: &[u8; 32]) -> Result<VerifyingKey, CryptoError> {
    let key = VerifyingKey::from_bytes(encoded).map_err(|_| CryptoError::BadSignature)?;
    let point = key.to_edwards();
    if point.compress().as_bytes() == encoded && point.is_torsion_free() {
        Ok(key)
    } else {
        Err(CryptoError::BadSignature)
    }
}

/// Checks that `sig` is `signer`'s signature over `label` and `parts`, as made
/// by [`AccountKeys::sign`].
///
/// The verification rule, which every client must apply identically:
///
/// - the message is the [`aad`] encoding of `label` and `parts`, and `label`
///   starts with `maurus/sig/`;
/// - the public key `A` is canonically encoded and torsion-free;
/// - Ed25519 as in RFC 8032, with the cofactorless equation
///   `[S]B = R + [k]A` (dalek's `verify_strict`);
/// - `S` is canonical (less than the group order) and `R` is canonically
///   encoded;
/// - neither `A` nor `R` is of small order.
///
/// # Errors
/// [`CryptoError::BadSignature`] for any failure, including a foreign label or
/// an invalid public key.
///
/// # Panics
/// If the label or a part is longer than `u32::MAX` bytes.
pub fn verify(
    signer: &PublicIdentity,
    label: &str,
    parts: &[&[u8]],
    sig: &[u8; 64],
) -> Result<(), CryptoError> {
    if !label.starts_with(SIGNATURE_PREFIX) {
        return Err(CryptoError::BadSignature);
    }
    verifying_key(&signer.ed25519)?
        .verify_strict(aad(label, parts).as_bytes(), &Signature::from_bytes(sig))
        .map_err(|_| CryptoError::BadSignature)
}

impl fmt::Debug for AccountKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccountKeys([REDACTED])")
    }
}

impl Zeroize for AccountKeys {
    fn zeroize(&mut self) {
        // Dropping the dalek keys wipes them.
        self.0 = None;
    }
}

// `StaticSecret` and `SigningKey` wipe themselves when dropped (checked above);
// the only other field is public.
impl ZeroizeOnDrop for AccountKeys {}

#[cfg(test)]
mod tests {
    use curve25519_dalek::{EdwardsPoint, Scalar, constants::EIGHT_TORSION};
    use sha2::Sha512;
    use zeroize::{Zeroize, ZeroizeOnDrop};

    use super::*;
    use crate::{CryptoError, Key32, aad, open, seal};

    const ID: [u8; 16] = [7; 16];

    // RFC 7748 §6.1 (Alice) and RFC 8032 §7.1 (TEST 1).
    const X_SECRET: &str = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
    const X_PUBLIC: &str = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
    const ED_SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    const ED_PUBLIC: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    const LABEL: &str = "maurus/sig/test/v1";
    const PARTS: &[&[u8]] = &[b"message"];

    fn hex<const N: usize>(s: &str) -> [u8; N] {
        assert_eq!(s.len(), 2 * N);
        std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
    }

    fn account_aad() -> crate::Aad {
        aad("maurus/account-keys/v1", &[&ID])
    }

    /// The RFC keys, loaded through the sealed format.
    fn rfc_keys(kek: &Key32) -> AccountKeys {
        let plaintext = [hex::<32>(X_SECRET), hex::<32>(ED_SEED)].concat();
        AccountKeys::unseal(kek, &ID, &seal(kek, &account_aad(), &plaintext)).unwrap()
    }

    #[test]
    fn seal_unseal_roundtrip_same_public() {
        let kek = Key32::random();
        let keys = AccountKeys::generate();
        let sealed = keys.seal(&kek, &ID);
        assert_eq!(sealed.len(), 24 + 64 + 16);
        let unsealed = AccountKeys::unseal(&kek, &ID, &sealed).unwrap();
        assert_eq!(unsealed.public(), keys.public());
        assert_eq!(unsealed.sign(LABEL, PARTS), keys.sign(LABEL, PARTS));
        assert_eq!(
            open(&kek, &account_aad(), &unsealed.seal(&kek, &ID))
                .unwrap()
                .expose(),
            open(&kek, &account_aad(), &sealed).unwrap().expose()
        );
    }

    #[test]
    fn sealed_layout_is_x25519_then_ed25519_seed() {
        let kek = Key32::random();
        let keys = rfc_keys(&kek);
        assert_eq!(keys.public().x25519, hex(X_PUBLIC));
        assert_eq!(keys.public().ed25519, hex(ED_PUBLIC));
        // The signed message is exactly the `aad` encoding.
        let expected = SigningKey::from_bytes(&hex(ED_SEED)).sign(aad(LABEL, PARTS).as_bytes());
        assert_eq!(keys.sign(LABEL, PARTS), expected.to_bytes());
        let opened = open(&kek, &account_aad(), &keys.seal(&kek, &ID)).unwrap();
        assert_eq!(
            opened.expose(),
            [hex::<32>(X_SECRET), hex::<32>(ED_SEED)].concat()
        );
    }

    #[test]
    fn generated_keys_are_distinct() {
        let kek = Key32::random();
        let (a, b) = (AccountKeys::generate(), AccountKeys::generate());
        assert_ne!(a.public().x25519, b.public().x25519);
        assert_ne!(a.public().ed25519, b.public().ed25519);
        // The two secrets of one account are independent.
        let secrets = open(&kek, &account_aad(), &a.seal(&kek, &ID)).unwrap();
        assert_ne!(secrets.expose()[..32], secrets.expose()[32..]);
    }

    #[test]
    fn unseal_wrong_kek_fails() {
        let sealed = AccountKeys::generate().seal(&Key32::random(), &ID);
        assert!(matches!(
            AccountKeys::unseal(&Key32::random(), &ID, &sealed),
            Err(CryptoError::Decrypt)
        ));
    }

    #[test]
    fn unseal_wrong_account_id_fails() {
        let kek = Key32::random();
        let sealed = AccountKeys::generate().seal(&kek, &ID);
        assert!(matches!(
            AccountKeys::unseal(&kek, &[8; 16], &sealed),
            Err(CryptoError::Decrypt)
        ));
    }

    #[test]
    fn unseal_rejects_wrong_length_plaintext() {
        let kek = Key32::random();
        for len in [0, 32, 63, 65] {
            let sealed = seal(&kek, &account_aad(), &vec![1; len]);
            assert!(matches!(
                AccountKeys::unseal(&kek, &ID, &sealed),
                Err(CryptoError::Decrypt)
            ));
        }
    }

    #[test]
    fn sign_verify_ok() {
        let keys = AccountKeys::generate();
        let sig = keys.sign(LABEL, PARTS);
        assert_eq!(verify(&keys.public(), LABEL, PARTS, &sig), Ok(()));
    }

    fn assert_bad_signature(signer: &PublicIdentity, label: &str, parts: &[&[u8]], sig: &[u8; 64]) {
        assert_eq!(
            verify(signer, label, parts, sig),
            Err(CryptoError::BadSignature)
        );
    }

    #[test]
    fn verify_rejects_other_key() {
        let sig = AccountKeys::generate().sign(LABEL, PARTS);
        let other = AccountKeys::generate().public();
        assert_bad_signature(&other, LABEL, PARTS, &sig);
    }

    #[test]
    fn verify_rejects_modified_msg() {
        let keys = AccountKeys::generate();
        let sig = keys.sign(LABEL, PARTS);
        assert_bad_signature(&keys.public(), LABEL, &[b"messagf"], &sig);
    }

    #[test]
    fn signature_bound_to_label() {
        let keys = AccountKeys::generate();
        let sig = keys.sign("maurus/sig/grant/v1", PARTS);
        assert_bad_signature(&keys.public(), "maurus/sig/item/v1", PARTS, &sig);
    }

    #[test]
    fn signature_bound_to_parts_boundaries() {
        let keys = AccountKeys::generate();
        let sig = keys.sign(LABEL, &[b"ab", b"c"]);
        assert_bad_signature(&keys.public(), LABEL, &[b"a", b"bc"], &sig);
        assert_bad_signature(&keys.public(), LABEL, &[b"abc"], &sig);
    }

    #[test]
    #[should_panic(expected = "signature labels must start with")]
    fn sign_rejects_non_sig_label() {
        let _ = AccountKeys::generate().sign("maurus/account-keys/v1", PARTS);
    }

    #[test]
    fn verify_rejects_non_sig_label() {
        // A valid Ed25519 signature over the right bytes, under a foreign label.
        let label = "maurus/account-keys/v1";
        let keys = rfc_keys(&Key32::random());
        let sig = SigningKey::from_bytes(&hex(ED_SEED)).sign(aad(label, PARTS).as_bytes());
        assert_bad_signature(&keys.public(), label, PARTS, &sig.to_bytes());
    }

    #[test]
    fn verify_rejects_modified_signature() {
        let keys = AccountKeys::generate();
        let sig = keys.sign(LABEL, PARTS);
        for byte in [0, 31, 32, 63] {
            let mut bad = sig;
            bad[byte] ^= 1;
            assert_bad_signature(&keys.public(), LABEL, PARTS, &bad);
        }
    }

    #[test]
    fn verify_rejects_noncanonical_s() {
        // The group order, little endian. `s + order` satisfies the same
        // equation as `s`, so accepting it would make signatures malleable.
        let order: [u8; 32] =
            hex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
        let keys = AccountKeys::generate();
        let mut sig = keys.sign(LABEL, PARTS);
        let mut carry = 0;
        for (byte, add) in sig[32..].iter_mut().zip(order) {
            let sum = u16::from(*byte) + u16::from(add) + carry;
            *byte = sum.to_le_bytes()[0];
            carry = sum >> 8;
        }
        assert_bad_signature(&keys.public(), LABEL, PARTS, &sig);
    }

    fn signer(ed25519: [u8; 32]) -> PublicIdentity {
        PublicIdentity {
            x25519: [0; 32],
            ed25519,
        }
    }

    #[test]
    fn verify_rejects_invalid_public_key() {
        // The identity point has low order. With R = identity and s = 0, a
        // non-strict verifier accepts this signature for every message.
        let mut identity = [0; 32];
        identity[0] = 1;
        let mut forged = [0; 64];
        forged[0] = 1;
        // y = 2 is not the y coordinate of any curve point.
        let mut off_curve = [0; 32];
        off_curve[0] = 2;
        for ed25519 in [identity, off_curve] {
            assert_bad_signature(&signer(ed25519), LABEL, PARTS, &forged);
        }
    }

    #[test]
    fn verify_rejects_torsioned_key() {
        // A = aB + T, with T of order 8. A signature made with `a` passes
        // `verify_strict` whenever the challenge is a multiple of 8, so the
        // torsion check is the only thing that rejects it.
        let a = Scalar::from(0x1234_5678_u64);
        let r = Scalar::from(0x9abc_def0_u64);
        let torsioned = (EdwardsPoint::mul_base(&a) + EIGHT_TORSION[1]).compress();
        let big_r = EdwardsPoint::mul_base(&r).compress();
        let key = VerifyingKey::from_bytes(&torsioned.to_bytes()).unwrap();
        assert!(!key.is_weak());

        let (message, sig) = (0..=u8::MAX)
            .find_map(|counter| {
                let message = [counter];
                let encoded = aad(LABEL, &[&message]);
                let k = Scalar::from_bytes_mod_order_wide(
                    &Sha512::new()
                        .chain_update(big_r.as_bytes())
                        .chain_update(torsioned.as_bytes())
                        .chain_update(encoded.as_bytes())
                        .finalize()
                        .into(),
                );
                let mut sig = [0; 64];
                sig[..32].copy_from_slice(big_r.as_bytes());
                sig[32..].copy_from_slice((r + k * a).as_bytes());
                key.verify_strict(encoded.as_bytes(), &Signature::from_bytes(&sig))
                    .is_ok()
                    .then_some((message, sig))
            })
            .expect("one challenge in eight is a multiple of 8");
        assert_bad_signature(&signer(torsioned.to_bytes()), LABEL, &[&message], &sig);
    }

    #[test]
    fn verify_rejects_noncanonical_key_encoding() {
        // Encodings of y + p (p = 2^255 - 19) that dalek decodes as y. Nobody
        // knows a private key for these points, so no signature can be made:
        // the key check itself is tested.
        let mut accepted_by_dalek = 0;
        let mut not_small_order = 0;
        for y in 0..19 {
            for sign_bit in [0, 0x80] {
                let mut encoded = [0xff; 32];
                encoded[0] = 0xed + y;
                encoded[31] = 0x7f | sign_bit;
                if let Ok(key) = VerifyingKey::from_bytes(&encoded) {
                    accepted_by_dalek += 1;
                    not_small_order += u32::from(!key.is_weak());
                    assert_ne!(key.to_edwards().compress().to_bytes(), encoded);
                    assert_eq!(verifying_key(&encoded), Err(CryptoError::BadSignature));
                }
            }
        }
        assert!(accepted_by_dalek > 0 && not_small_order > 0);
        assert!(verifying_key(&hex(ED_PUBLIC)).is_ok());
    }

    #[test]
    fn fingerprint_is_stable_and_distinct() {
        let known = PublicIdentity {
            x25519: hex(X_PUBLIC),
            ed25519: hex(ED_PUBLIC),
        };
        // SHA-256 of the length-prefixed label, X25519 and Ed25519 keys,
        // computed independently.
        assert_eq!(
            known.fingerprint(),
            hex("e8c09487a6529c7547cd2ff21956777e83604ac3392d1ab2ff2d6859e590a0cb")
        );

        let mut other_x = known.clone();
        other_x.x25519[0] ^= 1;
        let mut other_ed = known.clone();
        other_ed.ed25519[0] ^= 1;
        let swapped = PublicIdentity {
            x25519: known.ed25519,
            ed25519: known.x25519,
        };
        for other in [other_x, other_ed, swapped] {
            assert_ne!(other.fingerprint(), known.fingerprint());
        }
    }

    #[test]
    fn public_identity_is_serializable() {
        fn assert_serde<T: serde::Serialize + serde::de::DeserializeOwned>() {}
        assert_serde::<PublicIdentity>();
    }

    #[test]
    fn account_keys_debug_redacted() {
        let debug = format!("{:?}", AccountKeys::generate());
        assert_eq!(debug, "AccountKeys([REDACTED])");
    }

    #[test]
    fn account_keys_are_zeroize_on_drop() {
        fn assert_zod<T: Zeroize + ZeroizeOnDrop>() {}
        assert_zod::<AccountKeys>();
    }

    #[test]
    #[should_panic(expected = "account keys used after zeroize")]
    fn zeroized_keys_cannot_sign() {
        let mut keys = AccountKeys::generate();
        keys.zeroize();
        let _ = keys.sign(LABEL, PARTS);
    }
}
