//! Item keys and item content (spec §7.4).
//!
//! Each item has its own key, sealed under the vault key. Its content is
//! padded and sealed under the item key. The AAD binds every ciphertext to
//! its vault, item, vault key version and revision. An `ItemKey` knows its
//! vault and item, so callers never restate (and cannot mismatch) them.

use std::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{CryptoError, Key32, SecretBytes, VaultKey, aad, open, padding, seal};

const ITEM_KEY_LABEL: &str = "maurus/item-key/v1";
const ITEM_CONTENT_LABEL: &str = "maurus/item-content/v1";

/// The random key of one item, bound to its vault and item. It cannot be
/// cloned, and `Debug` does not print the key.
pub struct ItemKey {
    vault_id: [u8; 16],
    item_id: [u8; 16],
    key: Key32,
}

impl ItemKey {
    /// Generates a random key for item `item_id` in vault `vault_id`.
    ///
    /// # Panics
    /// If the operating system cannot provide randomness.
    #[must_use]
    pub fn generate(vault_id: [u8; 16], item_id: [u8; 16]) -> Self {
        Self {
            vault_id,
            item_id,
            key: Key32::random(),
        }
    }

    /// The vault this key belongs to.
    #[must_use]
    pub fn vault_id(&self) -> &[u8; 16] {
        &self.vault_id
    }

    /// The item this key belongs to.
    #[must_use]
    pub fn item_id(&self) -> &[u8; 16] {
        &self.item_id
    }
}

impl fmt::Debug for ItemKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ItemKey")
            .field("vault_id", &self.vault_id)
            .field("item_id", &self.item_id)
            .field("key", &format_args!("[REDACTED]"))
            .finish()
    }
}

impl Zeroize for ItemKey {
    fn zeroize(&mut self) {
        self.key.zeroize();
    }
}

// The `Key32` field wipes itself when dropped.
impl ZeroizeOnDrop for ItemKey {}

fn item_key_aad(vk: &VaultKey, item_id: &[u8; 16]) -> crate::Aad {
    aad(
        ITEM_KEY_LABEL,
        &[vk.vault_id(), item_id, &vk.version().to_be_bytes()],
    )
}

fn content_aad(ik: &ItemKey, revision: u64) -> crate::Aad {
    aad(
        ITEM_CONTENT_LABEL,
        &[&ik.vault_id, &ik.item_id, &revision.to_be_bytes()],
    )
}

/// Seals an item key under the vault key.
///
/// AAD = `"maurus/item-key/v1" | vault_id | item_id | vault key version`,
/// taken from `vk` and `ik`.
///
/// # Errors
/// [`CryptoError::InvalidParams`] if `ik` belongs to a different vault than
/// `vk`.
pub fn seal_item_key(vk: &VaultKey, ik: &ItemKey) -> Result<Vec<u8>, CryptoError> {
    if vk.vault_id() != ik.vault_id() {
        return Err(CryptoError::InvalidParams);
    }
    Ok(seal(
        vk.key(),
        &item_key_aad(vk, &ik.item_id),
        ik.key.expose(),
    ))
}

/// Opens the key of item `item_id`, sealed by [`seal_item_key`] under `vk`.
/// The result is bound to `vk`'s vault and `item_id`.
///
/// # Errors
/// [`CryptoError::Decrypt`] if the input was modified, or sealed under
/// another vault key, key version, vault or item.
pub fn open_item_key(
    vk: &VaultKey,
    item_id: &[u8; 16],
    sealed: &[u8],
) -> Result<ItemKey, CryptoError> {
    let opened = open(vk.key(), &item_key_aad(vk, item_id), sealed)?;
    let bytes: &[u8; 32] = opened
        .expose()
        .try_into()
        .map_err(|_| CryptoError::Decrypt)?;
    // Copied straight into the key's heap buffer; `opened` wipes itself.
    let mut key = Key32::zeroed();
    key.expose_mut().copy_from_slice(bytes);
    Ok(ItemKey {
        vault_id: *vk.vault_id(),
        item_id: *item_id,
        key,
    })
}

/// Pads and seals item content under the item key.
///
/// AAD = `"maurus/item-content/v1" | vault_id | item_id | revision`, with
/// the vault and item taken from `ik`.
///
/// # Panics
/// If `plaintext` is longer than `u32::MAX` bytes.
#[must_use]
pub fn seal_content(ik: &ItemKey, revision: u64, plaintext: &[u8]) -> Vec<u8> {
    let padded = padding::pad(plaintext);
    seal(&ik.key, &content_aad(ik, revision), &padded)
}

/// Opens item content sealed by [`seal_content`] and removes the padding.
///
/// # Errors
/// [`CryptoError::Decrypt`] if the input was modified, sealed under another
/// key, vault, item or revision, or is not canonically padded.
pub fn open_content(
    ik: &ItemKey,
    revision: u64,
    sealed: &[u8],
) -> Result<SecretBytes, CryptoError> {
    let padded = open(&ik.key, &content_aad(ik, revision), sealed)?;
    // Authenticated already, so this reveals nothing to an attacker; the error
    // stays the single opaque variant all the same.
    let data = padding::unpad(padded.expose()).map_err(|_| CryptoError::Decrypt)?;
    Ok(SecretBytes::new(data.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const VAULT: [u8; 16] = [1; 16];
    const ITEM: [u8; 16] = [2; 16];
    const OTHER: [u8; 16] = [9; 16];
    const CONTENT: &[u8] = b"{\"title\":\"mail\",\"password\":\"hunter2\"}";

    fn assert_decrypt<T: fmt::Debug>(result: Result<T, CryptoError>) {
        assert!(matches!(result, Err(CryptoError::Decrypt)), "{result:?}");
    }

    /// The same key bytes as `ik`, bound to another vault and item.
    fn rebound(ik: &ItemKey, vault_id: [u8; 16], item_id: [u8; 16]) -> ItemKey {
        ItemKey {
            vault_id,
            item_id,
            key: Key32::from_bytes(*ik.key.expose()),
        }
    }

    fn content_aad_for(vault_id: &[u8; 16], item_id: &[u8; 16], revision: u64) -> crate::Aad {
        aad(
            ITEM_CONTENT_LABEL,
            &[vault_id, item_id, &revision.to_be_bytes()],
        )
    }

    #[test]
    fn item_key_roundtrip() {
        let vk = VaultKey::generate(VAULT, 1);
        let ik = ItemKey::generate(VAULT, ITEM);
        let sealed = seal_item_key(&vk, &ik).unwrap();
        assert_eq!(sealed.len(), 24 + 32 + 16);
        let opened = open_item_key(&vk, &ITEM, &sealed).unwrap();
        assert_eq!(opened.key.expose(), ik.key.expose());
        assert_eq!(opened.vault_id(), &VAULT);
        assert_eq!(opened.item_id(), &ITEM);
    }

    #[test]
    fn seal_item_key_rejects_key_of_other_vault() {
        let vk = VaultKey::generate(VAULT, 1);
        let ik = ItemKey::generate(OTHER, ITEM);
        assert_eq!(seal_item_key(&vk, &ik), Err(CryptoError::InvalidParams));
    }

    #[test]
    fn item_key_bound_to_item_id() {
        let vk = VaultKey::generate(VAULT, 1);
        let sealed = seal_item_key(&vk, &ItemKey::generate(VAULT, ITEM)).unwrap();
        assert_decrypt(open_item_key(&vk, &OTHER, &sealed));
        // Same vault key bytes, claimed to be another vault's.
        let other_vault = VaultKey::from_parts_for_tests(OTHER, 1, vk.key().expose());
        assert_decrypt(open_item_key(&other_vault, &ITEM, &sealed));
        assert_decrypt(open_item_key(&VaultKey::generate(VAULT, 1), &ITEM, &sealed));
    }

    #[test]
    fn item_key_bound_to_vault_key_version() {
        let vk = VaultKey::generate(VAULT, 1);
        let sealed = seal_item_key(&vk, &ItemKey::generate(VAULT, ITEM)).unwrap();
        // Same key bytes, different version: only the AAD differs.
        let other_version = VaultKey::from_parts_for_tests(VAULT, 2, vk.key().expose());
        assert_decrypt(open_item_key(&other_version, &ITEM, &sealed));
        let item_aad = aad(ITEM_KEY_LABEL, &[&VAULT, &ITEM, &1u32.to_be_bytes()]);
        assert!(open(vk.key(), &item_aad, &sealed).is_ok());
    }

    #[test]
    fn item_key_rejects_wrong_length() {
        let vk = VaultKey::generate(VAULT, 1);
        let item_aad = aad(ITEM_KEY_LABEL, &[&VAULT, &ITEM, &1u32.to_be_bytes()]);
        for len in [0, 31, 33] {
            let sealed = seal(vk.key(), &item_aad, &vec![7; len]);
            assert_decrypt(open_item_key(&vk, &ITEM, &sealed));
        }
    }

    #[test]
    fn content_roundtrip() {
        let ik = ItemKey::generate(VAULT, ITEM);
        for plaintext in [&b""[..], CONTENT, &[0u8; 300], &[0xFF; 70000]] {
            let sealed = seal_content(&ik, 4, plaintext);
            let opened = open_content(&ik, 4, &sealed).unwrap();
            assert_eq!(opened.expose(), plaintext);
        }
    }

    #[test]
    fn content_bound_to_revision() {
        let ik = ItemKey::generate(VAULT, ITEM);
        let sealed = seal_content(&ik, 4, CONTENT);
        assert_decrypt(open_content(&ik, 3, &sealed));
        assert_decrypt(open_content(&ik, 5, &sealed));
    }

    #[test]
    fn content_bound_to_vault() {
        let ik = ItemKey::generate(VAULT, ITEM);
        let sealed = seal_content(&ik, 4, CONTENT);
        // Same key bytes, other vault: only the AAD differs.
        assert_decrypt(open_content(&rebound(&ik, OTHER, ITEM), 4, &sealed));
        assert!(open_content(&rebound(&ik, VAULT, ITEM), 4, &sealed).is_ok());
    }

    #[test]
    fn content_bound_to_item_and_key() {
        let ik = ItemKey::generate(VAULT, ITEM);
        let sealed = seal_content(&ik, 4, CONTENT);
        assert_decrypt(open_content(&rebound(&ik, VAULT, OTHER), 4, &sealed));
        assert_decrypt(open_content(&ItemKey::generate(VAULT, ITEM), 4, &sealed));
    }

    #[test]
    fn content_aad_encodes_revision_big_endian() {
        let ik = ItemKey::generate(VAULT, ITEM);
        let sealed = seal_content(&ik, 0x0102, CONTENT);
        let padded = open(&ik.key, &content_aad_for(&VAULT, &ITEM, 0x0102), &sealed).unwrap();
        assert_eq!(padded.len(), 256);
    }

    #[test]
    fn ciphertexts_of_similar_lengths_match() {
        let ik = ItemKey::generate(VAULT, ITEM);
        let short = seal_content(&ik, 1, &[7; 10]);
        let long = seal_content(&ik, 1, &[7; 200]);
        assert_eq!(short.len(), long.len());
        assert_eq!(short.len(), 24 + 256 + 16);
    }

    #[test]
    fn content_rejects_bad_length_prefix() {
        let ik = ItemKey::generate(VAULT, ITEM);
        let mut padded = vec![0u8; 256];
        padded[3] = 253; // longer than the 252 bytes that follow
        let sealed = seal(&ik.key, &content_aad_for(&VAULT, &ITEM, 1), &padded);
        assert_decrypt(open_content(&ik, 1, &sealed));
    }

    #[test]
    fn content_rejects_nonzero_padding_byte() {
        let ik = ItemKey::generate(VAULT, ITEM);
        let aad = content_aad_for(&VAULT, &ITEM, 1);
        let mut padded = vec![0u8; 256];
        padded[3] = 3;
        padded[4..7].copy_from_slice(b"abc");
        // Canonical: opens.
        let sealed = seal(&ik.key, &aad, &padded);
        assert_eq!(open_content(&ik, 1, &sealed).unwrap().expose(), b"abc");
        // One non-zero padding byte, first or last: rejected.
        for at in [7, 255] {
            let mut tampered = padded.clone();
            tampered[at] = 1;
            let sealed = seal(&ik.key, &aad, &tampered);
            assert_decrypt(open_content(&ik, 1, &sealed));
        }
    }

    #[test]
    fn content_rejects_wrong_bucket_size() {
        let ik = ItemKey::generate(VAULT, ITEM);
        let mut padded = vec![0u8; 512];
        padded[3] = 3;
        let sealed = seal(&ik.key, &content_aad_for(&VAULT, &ITEM, 1), &padded);
        assert_decrypt(open_content(&ik, 1, &sealed));
    }

    #[test]
    fn item_key_is_secret_type() {
        fn assert_zod<T: Zeroize + ZeroizeOnDrop>() {}
        assert_zod::<ItemKey>();
        let mut ik = ItemKey::generate(VAULT, ITEM);
        let debug = format!("{ik:?}");
        assert!(debug.contains("key: [REDACTED]"), "{debug}");
        assert!(!debug.contains(&format!("{:?}", ik.key.expose())));
        ik.zeroize();
        assert_eq!(ik.key.expose(), &[0; 32]);
    }
}
