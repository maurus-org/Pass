//! Length padding, so ciphertext sizes reveal only a coarse size bucket.
//!
//! Encoding: `u32 big-endian length || data || zero bytes`. The total size is
//! the next power of two, at least 256 and at most 65536. Beyond 65536 it is
//! the next multiple of 65536.

use zeroize::Zeroizing;

use crate::CryptoError;

const LEN_PREFIX: usize = 4;
const MIN_BUCKET: usize = 256;
const MAX_POW2_BUCKET: usize = 65536;

/// The padded size for `data_len` bytes of plaintext.
///
/// # Panics
/// If the padded size overflows `usize`.
pub(crate) fn padded_len(data_len: usize) -> usize {
    checked_padded_len(data_len).expect("padded length overflows usize")
}

/// [`padded_len`], or `None` if the size overflows `usize`.
fn checked_padded_len(data_len: usize) -> Option<usize> {
    let total = data_len.checked_add(LEN_PREFIX)?;
    if total <= MAX_POW2_BUCKET {
        Some(total.next_power_of_two().max(MIN_BUCKET))
    } else {
        total.checked_next_multiple_of(MAX_POW2_BUCKET)
    }
}

/// Pads `data` into a buffer that is wiped when dropped.
///
/// # Panics
/// If `data` is longer than `u32::MAX` bytes.
pub(crate) fn pad(data: &[u8]) -> Zeroizing<Vec<u8>> {
    let len = u32::try_from(data.len()).expect("plaintext longer than u32::MAX bytes");
    // Allocated at its final size, so no reallocation leaves copies behind.
    let mut padded = Zeroizing::new(vec![0u8; padded_len(data.len())]);
    padded[..LEN_PREFIX].copy_from_slice(&len.to_be_bytes());
    padded[LEN_PREFIX..LEN_PREFIX + data.len()].copy_from_slice(data);
    padded
}

/// Removes the padding added by [`pad`] and returns the original data.
///
/// Never panics.
///
/// # Errors
/// [`CryptoError::InvalidEncoding`] if the buffer is shorter than the length
/// prefix, the length exceeds the remaining bytes, the buffer is not exactly
/// the bucket size [`pad`] gives that length, or a padding byte is not zero.
pub(crate) fn unpad(padded: &[u8]) -> Result<&[u8], CryptoError> {
    let (prefix, rest) = padded
        .split_first_chunk::<LEN_PREFIX>()
        .ok_or(CryptoError::InvalidEncoding)?;
    let len =
        usize::try_from(u32::from_be_bytes(*prefix)).map_err(|_| CryptoError::InvalidEncoding)?;
    if len > rest.len() || checked_padded_len(len) != Some(padded.len()) {
        return Err(CryptoError::InvalidEncoding);
    }
    let (data, padding) = rest.split_at(len);
    // The exact bucket size and zero padding: exactly one encoding per
    // plaintext, so the plaintext alone determines the padded bytes.
    if padding.iter().any(|&b| b != 0) {
        return Err(CryptoError::InvalidEncoding);
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padding_sizes() {
        assert_eq!(pad(&[]).len(), 256);
        assert_eq!(pad(&[1; 252]).len(), 256);
        assert_eq!(pad(&[1; 253]).len(), 512);
        assert_eq!(pad(&[1; 70000]).len(), 131_072);
        assert_eq!(padded_len(0), 256);
        assert_eq!(padded_len(252), 256);
        assert_eq!(padded_len(253), 512);
        assert_eq!(padded_len(1000), 1024);
        assert_eq!(padded_len(65532), 65536);
        assert_eq!(padded_len(65533), 131_072);
        assert_eq!(padded_len(70000), 131_072);
        assert_eq!(padded_len(131_068), 131_072);
        assert_eq!(padded_len(131_069), 196_608);
    }

    #[test]
    fn pad_layout() {
        let padded = pad(b"abc");
        assert_eq!(&padded[..7], b"\0\0\0\x03abc");
        assert!(padded[7..].iter().all(|&b| b == 0));
    }

    #[test]
    fn pad_unpad_roundtrip() {
        for len in [0, 1, 252, 253, 1000, 65532, 65533, 70000] {
            let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8 + 1).collect();
            assert_eq!(unpad(&pad(&data)).unwrap(), &data[..]);
        }
    }

    #[test]
    fn unpad_rejects_bad_length() {
        let mut padded = pad(b"abc").to_vec();
        // Length larger than what follows the prefix.
        padded[..4].copy_from_slice(&253u32.to_be_bytes());
        assert_eq!(unpad(&padded), Err(CryptoError::InvalidEncoding));
        padded[..4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(unpad(&padded), Err(CryptoError::InvalidEncoding));
        // Exactly fills the buffer: allowed.
        padded[..4].copy_from_slice(&252u32.to_be_bytes());
        assert!(unpad(&padded).is_ok());
        // Too short to hold the prefix.
        for len in 0..4 {
            assert_eq!(unpad(&padded[..len]), Err(CryptoError::InvalidEncoding));
        }
    }

    #[test]
    fn unpad_rejects_wrong_bucket_size() {
        // Valid prefix and zero padding, but not the size `pad` produces.
        let mut short = vec![0u8; 255];
        short[3] = 3;
        assert_eq!(unpad(&short), Err(CryptoError::InvalidEncoding));
        let mut long = vec![0u8; 512];
        long[3] = 3;
        assert_eq!(unpad(&long), Err(CryptoError::InvalidEncoding));
        // 300 bytes of data belong in 512, not 1024.
        let mut big = vec![0u8; 1024];
        big[..4].copy_from_slice(&300u32.to_be_bytes());
        assert_eq!(unpad(&big), Err(CryptoError::InvalidEncoding));
        big.truncate(512);
        assert!(unpad(&big).is_ok());
        // Beyond 65536: multiples of 65536 only.
        let mut huge = vec![0u8; 131_072 + 65536];
        huge[..4].copy_from_slice(&70000u32.to_be_bytes());
        assert_eq!(unpad(&huge), Err(CryptoError::InvalidEncoding));
        huge.truncate(131_072);
        assert!(unpad(&huge).is_ok());
    }

    #[test]
    fn unpad_rejects_nonzero_padding() {
        let mut padded = pad(b"abc").to_vec();
        *padded.last_mut().unwrap() = 1;
        assert_eq!(unpad(&padded), Err(CryptoError::InvalidEncoding));
        let mut padded = pad(b"abc").to_vec();
        padded[7] = 0x80;
        assert_eq!(unpad(&padded), Err(CryptoError::InvalidEncoding));
    }

    #[test]
    fn unpad_never_panics() {
        // Every length prefix against a few buffer sizes, including garbage.
        for size in [0usize, 3, 4, 5, 8, 256] {
            for prefix in [0u32, 1, 3, 4, 251, 252, 253, 255, 256, u32::MAX] {
                let mut buf = vec![0xAA; size];
                if size >= 4 {
                    buf[..4].copy_from_slice(&prefix.to_be_bytes());
                }
                let _ = unpad(&buf);
            }
        }
    }
}
