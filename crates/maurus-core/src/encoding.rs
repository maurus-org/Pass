//! Canonical byte encoding of items: a version byte followed by postcard.
//!
//! An item has exactly one accepted encoding: [`encode_item`] always produces
//! it and [`decode_item`] refuses every other byte string.

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{CoreError, ItemV1};

/// First byte of an encoded [`ItemV1`].
const SCHEMA_V1: u8 = 0x01;

/// Encodes an item: the version byte, then the item in postcard.
///
/// Equal items give equal bytes. The result holds the item's secrets and is
/// wiped when dropped.
#[must_use]
pub fn encode_item(item: &ItemV1) -> Zeroizing<Vec<u8>> {
    // Sized up front: a growing buffer would leave unwiped copies of the
    // secrets behind each time it moved.
    let len = postcard::experimental::serialized_size(item).expect("items always serialize");
    let mut out = Zeroizing::new(vec![0; 1 + len]);
    out[0] = SCHEMA_V1;
    postcard::to_slice(item, &mut out[1..]).expect("the buffer has the serialized size");
    out
}

/// Decodes the output of [`encode_item`].
///
/// # Errors
/// [`CoreError::UnsupportedVersion`] for an unknown version;
/// [`CoreError::InvalidInput`] for a malformed item, trailing bytes or any
/// other non-canonical encoding.
pub fn decode_item(bytes: &[u8]) -> Result<ItemV1, CoreError> {
    const INVALID: CoreError = CoreError::InvalidInput("invalid item encoding");

    let body = match bytes.split_first() {
        Some((&SCHEMA_V1, body)) => body,
        Some(_) => return Err(CoreError::UnsupportedVersion),
        None => return Err(INVALID),
    };
    let item = postcard::from_bytes(body).map_err(|_| INVALID)?;
    // postcard is lenient (over-long varints, trailing bytes), so only the
    // exact bytes that encoding the item gives are accepted.
    if bool::from(encode_item(&item).ct_eq(bytes)) {
        Ok(item)
    } else {
        Err(INVALID)
    }
}

#[cfg(test)]
mod tests {
    use maurus_crypto::PublicIdentity;

    use super::*;
    use crate::model::tests::{login, secret};
    use crate::{CoreError, CustomField, ItemKind, ItemV1};

    const INVALID: CoreError = CoreError::InvalidInput("invalid item encoding");

    fn note() -> ItemV1 {
        ItemV1 {
            title: "Wifi".to_owned(),
            kind: ItemKind::Note,
            notes: secret("the router is in the hall"),
            fields: Vec::new(),
        }
    }

    fn roundtrip(item: &ItemV1) {
        assert_eq!(&decode_item(&encode_item(item)).unwrap(), item);
    }

    #[test]
    fn encode_decode_roundtrip_login() {
        roundtrip(&login());
    }

    #[test]
    fn encode_decode_roundtrip_note() {
        roundtrip(&note());
    }

    #[test]
    fn encoding_is_deterministic() {
        assert_eq!(*encode_item(&login()), *encode_item(&login().clone()));
    }

    // Pins the format: these bytes are sealed and their hash is signed.
    #[test]
    fn encoding_of_a_note_is_stable() {
        let item = ItemV1 {
            title: "t".to_owned(),
            kind: ItemKind::Note,
            notes: secret("n"),
            fields: Vec::new(),
        };
        assert_eq!(*encode_item(&item), [1, 1, b't', 1, 1, b'n', 0]);
    }

    #[test]
    fn decode_rejects_empty_input() {
        assert_eq!(decode_item(&[]), Err(INVALID));
    }

    #[test]
    fn decode_rejects_unknown_version() {
        for version in [0, 2, 255] {
            let mut bytes = encode_item(&note());
            bytes[0] = version;
            assert_eq!(decode_item(&bytes), Err(CoreError::UnsupportedVersion));
        }
    }

    #[test]
    fn decode_rejects_trailing_bytes() {
        let mut bytes = encode_item(&login()).to_vec();
        bytes.push(0);
        assert_eq!(decode_item(&bytes), Err(INVALID));
    }

    #[test]
    fn decode_rejects_truncated_and_garbage_input() {
        let bytes = encode_item(&login());
        for len in 0..bytes.len() {
            assert_eq!(decode_item(&bytes[..len]), Err(INVALID), "{len}");
        }
        // A title length far beyond the input, and an unknown item kind.
        assert_eq!(
            decode_item(&[1, 0xff, 0xff, 0xff, 0xff, 0x0f]),
            Err(INVALID)
        );
        assert_eq!(decode_item(&[1, 0, 9, 0, 0]), Err(INVALID));
    }

    #[test]
    fn decode_rejects_overlong_varint() {
        // An untitled, empty note.
        assert!(decode_item(&[1, 0, 1, 0, 0]).is_ok());
        // The same item with the title length 0 written as two bytes.
        assert_eq!(decode_item(&[1, 0x80, 0x00, 1, 0, 0]), Err(INVALID));
    }

    #[test]
    fn large_item_roundtrip_matches_allocvec() {
        let item = ItemV1 {
            title: "large".to_owned(),
            kind: ItemKind::Login {
                username: "alice".to_owned(),
                password: secret("password"),
                urls: (0..200)
                    .map(|i| format!("https://{i}.example.com"))
                    .collect(),
                totp: None,
            },
            notes: secret(&"n".repeat(100_000)),
            fields: (0..200)
                .map(|i| CustomField {
                    name: format!("name {i}"),
                    value: secret(&format!("value {i}")),
                    hidden: i % 2 == 0,
                })
                .collect(),
        };
        roundtrip(&item);

        let mut expected = vec![SCHEMA_V1];
        expected.extend(postcard::to_allocvec(&item).unwrap());
        assert_eq!(*encode_item(&item), expected);
    }

    #[test]
    fn public_identity_postcard_roundtrip() {
        let identity = PublicIdentity {
            x25519: [1; 32],
            ed25519: [2; 32],
        };
        let bytes = postcard::to_allocvec(&identity).unwrap();
        assert_eq!(bytes.len(), 64);
        assert_eq!(postcard::from_bytes(&bytes), Ok(identity));
    }
}
