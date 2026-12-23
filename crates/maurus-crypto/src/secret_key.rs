//! The device-held Secret Key and its human-copyable encoding.

use std::fmt;

use chacha20poly1305::aead::common::getrandom;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::CryptoError;

/// Crockford base32: no I, L, O or U.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// Format version. A future format gets a new prefix.
const PREFIX: &[u8; 2] = b"M1";
/// Data symbols: 128 bits in 26 five-bit symbols, the last 2 bits zero.
const DATA_LEN: usize = 26;
const CHECKSUM_LEN: usize = 2;
/// Symbols in the display form once dashes are removed.
const COMPACT_LEN: usize = PREFIX.len() + DATA_LEN + CHECKSUM_LEN;
/// Data symbols per dash-separated group.
const GROUPS: [usize; 5] = [6, 5, 5, 5, 5];
/// `M1-` + 26 data symbols + 4 inner dashes + `-` + 2 checksum symbols.
const DISPLAY_LEN: usize = COMPACT_LEN + GROUPS.len() + 1;
/// Checksum modulus: prime, greater than 32 and below 2^10 (see `checksum`).
const CHECKSUM_MODULUS: u16 = 1021;

/// A random 128-bit key held only on the user's devices, wiped when dropped.
///
/// It is mixed into the master-key derivation (spec §7.1), so a server dump
/// alone gives nothing to guess passwords against. It cannot be cloned, and
/// `Debug` does not print it.
pub struct SecretKey(Box<Zeroizing<[u8; 16]>>);

impl SecretKey {
    /// Generates a Secret Key from the operating system's random number
    /// generator.
    ///
    /// # Panics
    /// If the operating system cannot provide randomness.
    #[must_use]
    pub fn generate() -> Self {
        // Filled in place: the key never passes through the stack.
        let mut key = Box::new(Zeroizing::new([0; 16]));
        getrandom::fill(key.as_mut_slice())
            .expect("operating system random number generator failed");
        Self(key)
    }

    /// The display form, `M1-XXXXXX-XXXXX-XXXXX-XXXXX-XXXXX-CC`.
    #[must_use]
    pub fn to_display(&self) -> Zeroizing<String> {
        let data = encode_data(self.expose());
        let checksum = checksum(self.expose());
        // Exact capacity, so the string never reallocates and leaves no copy.
        let mut out = Zeroizing::new(String::with_capacity(DISPLAY_LEN));
        out.extend(PREFIX.iter().map(|&c| char::from(c)));
        let mut symbols = data.iter();
        for group in GROUPS {
            out.push('-');
            out.extend(symbols.by_ref().take(group).map(|&v| symbol(v)));
        }
        out.push('-');
        out.extend(checksum.iter().map(|&v| symbol(v)));
        debug_assert_eq!(out.len(), DISPLAY_LEN);
        out
    }

    /// The last data group of the display form, for "re-type part of it"
    /// confirmation prompts.
    #[must_use]
    pub fn last_group(&self) -> Zeroizing<String> {
        let data = encode_data(self.expose());
        let last = GROUPS[GROUPS.len() - 1];
        let mut out = Zeroizing::new(String::with_capacity(last));
        out.extend(data[DATA_LEN - last..].iter().map(|&v| symbol(v)));
        out
    }

    /// Parses the display form.
    ///
    /// # Errors
    /// [`CryptoError::InvalidEncoding`] for a wrong prefix, a wrong length, a
    /// character outside the alphabet, non-zero padding bits or a checksum
    /// mismatch.
    pub fn parse(text: &str) -> Result<Self, CryptoError> {
        // Normalised symbols, without dashes. Fixed size: no reallocation.
        let mut compact = Zeroizing::new([0u8; COMPACT_LEN]);
        let mut len = 0;
        for c in text.bytes().filter(|&c| c != b'-') {
            let slot = compact.get_mut(len).ok_or(CryptoError::InvalidEncoding)?;
            *slot = normalize(c);
            len += 1;
        }
        if len != COMPACT_LEN || compact[..PREFIX.len()] != PREFIX[..] {
            return Err(CryptoError::InvalidEncoding);
        }

        let mut values = Zeroizing::new([0u8; DATA_LEN + CHECKSUM_LEN]);
        for (value, &c) in values.iter_mut().zip(&compact[PREFIX.len()..]) {
            *value = value_of(c).ok_or(CryptoError::InvalidEncoding)?;
        }
        let bytes = decode_data(&values[..DATA_LEN])?;
        // The checksum is not secret and only catches typos: plain `!=` is fine.
        if checksum(&bytes)[..] != values[DATA_LEN..] {
            return Err(CryptoError::InvalidEncoding);
        }

        let mut key = Box::new(Zeroizing::new([0; 16]));
        key.copy_from_slice(&bytes[..]);
        Ok(Self(key))
    }

    /// Borrows the raw key bytes.
    pub(crate) fn expose(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey([REDACTED])")
    }
}

impl Zeroize for SecretKey {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

// The `Zeroizing` field wipes itself when dropped.
impl ZeroizeOnDrop for SecretKey {}

/// The alphabet character for a symbol value (0..32).
fn symbol(value: u8) -> char {
    char::from(ALPHABET[usize::from(value)])
}

/// Upper-cases and maps the confusable letters I and L to 1, and O to 0.
fn normalize(c: u8) -> u8 {
    match c.to_ascii_uppercase() {
        b'I' | b'L' => b'1',
        b'O' => b'0',
        other => other,
    }
}

/// The value (0..32) of a normalised alphabet character.
fn value_of(c: u8) -> Option<u8> {
    ALPHABET
        .iter()
        .position(|&a| a == c)
        .and_then(|i| u8::try_from(i).ok())
}

/// Encodes the 16 key bytes as 26 symbol values, padding the last 2 bits
/// with zeros.
fn encode_data(bytes: &[u8; 16]) -> Zeroizing<[u8; DATA_LEN]> {
    let mut out = Zeroizing::new([0u8; DATA_LEN]);
    let mut acc = Zeroizing::new(0u32);
    let mut bits = 0;
    let mut i = 0;
    for &b in bytes {
        *acc = (*acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out[i] = ((*acc >> bits) & 0x1F) as u8;
            i += 1;
        }
        *acc &= (1 << bits) - 1;
    }
    // 128 = 25 * 5 + 3: three bits remain, shifted up past 2 zero bits.
    out[i] = ((*acc << (5 - bits)) & 0x1F) as u8;
    out
}

/// Decodes 26 symbol values (0..32) into the 16 key bytes.
///
/// Rejects non-zero padding bits, so every key has exactly one encoding.
fn decode_data(values: &[u8]) -> Result<Zeroizing<[u8; 16]>, CryptoError> {
    if values.len() != DATA_LEN || values.iter().any(|&v| v > 0x1F) {
        return Err(CryptoError::InvalidEncoding);
    }
    let mut out = Zeroizing::new([0u8; 16]);
    let mut acc = Zeroizing::new(0u32);
    let mut bits = 0;
    let mut i = 0;
    for &v in values {
        *acc = (*acc << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out[i] = (*acc >> bits) as u8;
            i += 1;
        }
        *acc &= (1 << bits) - 1;
    }
    // 130 bits read, 128 used: the 2 left over are padding and must be zero.
    if i != 16 || bits != 2 || *acc != 0 {
        return Err(CryptoError::InvalidEncoding);
    }
    Ok(out)
}

/// `N mod 1021` as 2 symbol values (high 5 bits first), where `N` is the key
/// as a 128-bit big-endian integer.
///
/// 1021 is prime and greater than 32, so every single-symbol substitution and
/// every adjacent transposition is detected:
/// - a substitution of symbol value `a` by `b` changes `N` by `(b - a) * 32^i`
///   (scaled by the fixed 2-bit padding shift), and 1021 divides none of those
///   factors;
/// - swapping neighbouring data symbols `a`, `b` changes `N` by
///   `(a - b) * 31 * 32^i`, and 1021 divides none of those factors either;
/// - swapping the last data symbol with the first checksum symbol either sets
///   a padding bit (rejected as non-canonical) or changes `N` by `k` and the
///   checksum by `-128k` with `k = (b - a) / 4`, `0 < |k| <= 7`; it would pass
///   only if `129k ≡ 0 (mod 1021)`, which no such `k` satisfies;
/// - a swap inside the checksum or with the prefix changes only the checksum
///   or the prefix, which is then rejected.
///
/// It only catches typos and is not secret, so plain comparison is fine.
fn checksum(bytes: &[u8; 16]) -> [u8; CHECKSUM_LEN] {
    let remainder = bytes.iter().fold(0u16, |r, &b| {
        // r < 1021, so r * 256 + 255 < 2^18 fits easily in u32.
        let r = (u32::from(r) << 8 | u32::from(b)) % u32::from(CHECKSUM_MODULUS);
        u16::try_from(r).expect("remainder below the modulus")
    });
    [(remainder >> 5) as u8, (remainder & 0x1F) as u8]
}

#[cfg(test)]
pub(crate) fn from_bytes(bytes: [u8; 16]) -> SecretKey {
    SecretKey(Box::new(Zeroizing::new(bytes)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_zod<T: Zeroize + ZeroizeOnDrop>() {}

    #[test]
    fn secret_key_is_zeroize_on_drop_and_redacted() {
        assert_zod::<SecretKey>();
        let sk = SecretKey::generate();
        assert_eq!(format!("{sk:?}"), "SecretKey([REDACTED])");
    }

    #[test]
    fn secret_key_display_format() {
        let shown = from_bytes([0; 16]).to_display();
        let groups: Vec<&str> = shown.split('-').collect();
        let lens: Vec<usize> = groups.iter().map(|g| g.len()).collect();
        assert_eq!(groups[0], "M1");
        assert_eq!(lens, [2, 6, 5, 5, 5, 5, 2]);
        assert_eq!(&shown[..33], "M1-000000-00000-00000-00000-00000");
        assert!(shown.bytes().all(|c| c == b'-' || ALPHABET.contains(&c)));
    }

    #[test]
    fn secret_key_known_encoding() {
        // Produced independently by tools/vectors/secret_key.py.
        let vectors: [([u8; 16], &str); 4] = [
            ([0x00; 16], "M1-000000-00000-00000-00000-00000-00"),
            ([0xFF; 16], "M1-ZZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ-ZZZZW-M5"),
            ([0xA5; 16], "M1-MPJTB9-D5MPJ-TB9D5-MPJTB-9D5MM-1S"),
            (*b"0123456789abcdef", "M1-60RK4C-SM6MV-3EE1S-C5H66-S35CR-QW"),
        ];
        for (bytes, shown) in vectors {
            assert_eq!(*from_bytes(bytes).to_display(), shown);
            assert_eq!(SecretKey::parse(shown).unwrap().expose(), &bytes);
        }
    }

    #[test]
    fn secret_key_display_roundtrip() {
        for _ in 0..64 {
            let sk = SecretKey::generate();
            let parsed = SecretKey::parse(&sk.to_display()).expect("roundtrip");
            assert_eq!(parsed.expose(), sk.expose());
        }
        let sk = from_bytes([0xA5; 16]);
        assert_eq!(
            SecretKey::parse(&sk.to_display()).unwrap().expose(),
            &[0xA5; 16]
        );
    }

    #[test]
    fn secret_key_last_group() {
        let sk = SecretKey::generate();
        let shown = sk.to_display();
        assert_eq!(*sk.last_group(), shown.split('-').nth(5).unwrap());
    }

    #[test]
    fn secret_key_parse_tolerates_case_and_confusables() {
        // A fixed key whose data symbols include both '0' and '1', so the O->0
        // and I/L->1 mappings are always exercised on data, not just the prefix.
        let sk = from_bytes(*b"0123456789abcdef");
        let shown = sk.to_display();
        let data = &shown[3..];
        assert!(
            data.contains('0') && data.contains('1'),
            "{}",
            shown.as_str()
        );
        let variants = [
            shown.to_lowercase(),
            shown.replace('-', ""),
            shown.replace('1', "I").replace('0', "O"),
            shown.replace('1', "l").replace('0', "o"),
            shown.replace('1', "L"),
        ];
        for v in &variants {
            let parsed = SecretKey::parse(v).expect("tolerated variant");
            assert_eq!(parsed.expose(), sk.expose(), "variant {v}");
        }
    }

    /// Random keys for the exhaustive typo tests.
    const TYPO_KEYS: usize = 64;

    /// The display form without dashes: "M1" + 26 data + 2 checksum symbols.
    fn compact(sk: &SecretKey) -> Vec<u8> {
        sk.to_display().bytes().filter(|&c| c != b'-').collect()
    }

    fn rejected(text: &[u8]) -> bool {
        SecretKey::parse(std::str::from_utf8(text).unwrap()).err()
            == Some(CryptoError::InvalidEncoding)
    }

    #[test]
    fn secret_key_parse_rejects_single_char_typo() {
        // Guaranteed by the mod-1021 checksum, not merely likely: see `checksum`.
        for _ in 0..TYPO_KEYS {
            let original = compact(&SecretKey::generate());
            for pos in PREFIX.len()..PREFIX.len() + DATA_LEN {
                let value = value_of(original[pos]).unwrap();
                for (alt, &replacement) in (0u8..).zip(ALPHABET.iter()) {
                    if alt == value {
                        continue;
                    }
                    let mut typo = original.clone();
                    typo[pos] = replacement;
                    let last = pos == PREFIX.len() + DATA_LEN - 1;
                    if last && alt >> 2 == value >> 2 {
                        // Only the 2 padding bits differ: the key bytes are
                        // unchanged, so the checksum cannot help. The canonical
                        // padding check must reject it instead.
                        let values: Vec<u8> = typo[PREFIX.len()..PREFIX.len() + DATA_LEN]
                            .iter()
                            .map(|&c| value_of(c).unwrap())
                            .collect();
                        assert_eq!(
                            decode_data(&values).err(),
                            Some(CryptoError::InvalidEncoding)
                        );
                    }
                    assert!(
                        rejected(&typo),
                        "typo {} at data position {} accepted",
                        char::from(replacement),
                        pos - PREFIX.len()
                    );
                }
            }
        }
    }

    #[test]
    fn secret_key_parse_rejects_checksum_typo() {
        for _ in 0..TYPO_KEYS {
            let original = compact(&SecretKey::generate());
            for pos in PREFIX.len() + DATA_LEN..COMPACT_LEN {
                for &replacement in ALPHABET.iter().filter(|&&c| c != original[pos]) {
                    let mut typo = original.clone();
                    typo[pos] = replacement;
                    assert!(rejected(&typo));
                }
            }
        }
    }

    #[test]
    fn secret_key_parse_rejects_adjacent_transposition() {
        // Swaps neighbouring symbols in the dashed display form, so pairs that
        // straddle a dash (end of one group, start of the next) are included,
        // as are prefix/data, data/checksum and checksum/checksum pairs. Every
        // one is detected; see `checksum` for why.
        for _ in 0..TYPO_KEYS {
            let shown = SecretKey::generate().to_display();
            let display = shown.as_bytes().to_vec();
            let symbol_at: Vec<usize> =
                (0..display.len()).filter(|&i| display[i] != b'-').collect();
            assert_eq!(symbol_at.len(), COMPACT_LEN);
            for j in 0..COMPACT_LEN - 1 {
                let (a, b) = (symbol_at[j], symbol_at[j + 1]);
                if display[a] == display[b] {
                    continue;
                }
                let mut swapped = display.clone();
                swapped.swap(a, b);
                assert!(
                    rejected(&swapped),
                    "transposition at symbols {j},{} accepted",
                    j + 1
                );
            }
        }
    }

    #[test]
    fn secret_key_parse_rejects_non_alphabet_symbol() {
        let original = compact(&SecretKey::generate());
        for pos in [PREFIX.len(), PREFIX.len() + 10, PREFIX.len() + DATA_LEN - 1] {
            for bad in *b"Uu* " {
                let mut text = original.clone();
                text[pos] = bad;
                assert_eq!(text.len(), COMPACT_LEN);
                assert!(rejected(&text), "{:?} at {pos} accepted", char::from(bad));
            }
        }
    }

    #[test]
    fn secret_key_parse_rejects_wrong_prefix() {
        let shown = SecretKey::generate().to_display();
        for prefix in ["M2", "N1", "MM", "1M", ""] {
            let bad = format!("{prefix}{}", &shown[2..]);
            assert_eq!(
                SecretKey::parse(&bad).err(),
                Some(CryptoError::InvalidEncoding)
            );
        }
        // The prefix is mandatory, even when the rest is a valid key.
        assert!(SecretKey::parse(&shown[3..]).is_err());
    }

    #[test]
    fn secret_key_parse_rejects_wrong_length_and_garbage() {
        let shown = SecretKey::generate().to_display();
        let mut longer = shown.to_string();
        longer.push('0');
        for bad in [
            "",
            "M1",
            &shown[..shown.len() - 1],
            longer.as_str(),
            &shown.replace('-', " "),
            &shown.replacen('-', "U", 1),
            &format!("{}é", shown.as_str()),
        ] {
            assert_eq!(
                SecretKey::parse(bad).err(),
                Some(CryptoError::InvalidEncoding),
                "accepted {bad:?}"
            );
        }
    }

    #[test]
    fn secret_key_parse_rejects_nonzero_padding() {
        let shown = from_bytes([0; 16]).to_display();
        let compact: String = shown.chars().filter(|&c| c != '-').collect();
        // The last data symbol carries 3 data bits and 2 padding bits; '1' sets
        // a padding bit. Recompute nothing: any non-canonical form must fail
        // before or at the checksum, so it can never alias a valid key.
        let mut bad = compact.into_bytes();
        bad[27] = b'1';
        let bad = String::from_utf8(bad).unwrap();
        assert!(SecretKey::parse(&bad).is_err());
        // Directly exercise the padding check, independent of the checksum.
        assert_eq!(
            decode_data(&[1; 26]).err(),
            Some(CryptoError::InvalidEncoding)
        );
        assert!(decode_data(&[0; 26]).is_ok());
    }
}
