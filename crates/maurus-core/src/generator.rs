//! Random passwords and diceware passphrases.

use zeroize::{Zeroize, Zeroizing};

use crate::CoreError;

/// The EFF large wordlist, one word a line. See `data/README.md`.
const WORDLIST: &str = include_str!("../data/eff_large_wordlist.txt");

const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";
/// ASCII punctuation without the space, quotes, backslash and backtick, which
/// are awkward to type into a shell or a form.
const SYMBOLS: &[u8] = b"!#$%&()*+,-./:;<=>?@[]^_{|}~";

const PASSWORD_LENGTHS: std::ops::RangeInclusive<usize> = 8..=128;
const PASSPHRASE_WORDS: std::ops::RangeInclusive<usize> = 4..=20;

/// Which characters a generated password draws from, and how many.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CharsetOpts {
    /// Number of characters, 8 to 128.
    pub length: usize,
    /// Use `a` to `z`.
    pub lower: bool,
    /// Use `A` to `Z`.
    pub upper: bool,
    /// Use `0` to `9`.
    pub digits: bool,
    /// Use ASCII punctuation, except quotes, backslash and backtick.
    pub symbols: bool,
}

impl Default for CharsetOpts {
    /// 20 characters from all four classes.
    fn default() -> Self {
        Self {
            length: 20,
            lower: true,
            upper: true,
            digits: true,
            symbols: true,
        }
    }
}

/// Returns a random password with at least one character of each enabled class.
///
/// # Errors
///
/// [`CoreError::InvalidInput`] if the length is outside 8 to 128 or no class is
/// enabled.
///
/// # Panics
///
/// If the operating system random number generator fails.
pub fn generate_password(o: &CharsetOpts) -> Result<Zeroizing<String>, CoreError> {
    password_with(o, |n| uniform_below(n, random_u32))
}

/// [`generate_password`] with the sampler passed in, so tests can script it.
/// `below(n)` must return a uniform number under `n`.
fn password_with(
    o: &CharsetOpts,
    mut below: impl FnMut(u32) -> u32,
) -> Result<Zeroizing<String>, CoreError> {
    if !PASSWORD_LENGTHS.contains(&o.length) {
        return Err(CoreError::InvalidInput("password length must be 8 to 128"));
    }
    let classes: Vec<&[u8]> = [
        (o.lower, LOWER),
        (o.upper, UPPER),
        (o.digits, DIGITS),
        (o.symbols, SYMBOLS),
    ]
    .into_iter()
    .filter_map(|(enabled, class)| enabled.then_some(class))
    .collect();
    if classes.is_empty() {
        return Err(CoreError::InvalidInput("no character class is enabled"));
    }
    let alphabet = classes.concat();
    let size = alphabet.len() as u32;

    // Sized once, so that no copy is left behind by a reallocation.
    let mut password = Zeroizing::new(String::with_capacity(o.length));
    loop {
        for _ in 0..o.length {
            password.push(char::from(alphabet[below(size) as usize]));
        }
        // The whole password is drawn again, so that every password which
        // covers the classes is equally likely.
        if classes
            .iter()
            .all(|class| password.bytes().any(|b| class.contains(&b)))
        {
            return Ok(password);
        }
        // Wipes the rejected candidate and keeps the allocation.
        password.zeroize();
    }
}

/// Returns `words` random words of the EFF large wordlist joined by `sep`.
///
/// # Errors
///
/// [`CoreError::InvalidInput`] if `words` is outside 4 to 20.
///
/// # Panics
///
/// If the operating system random number generator fails.
pub fn generate_passphrase(words: usize, sep: char) -> Result<Zeroizing<String>, CoreError> {
    if !PASSPHRASE_WORDS.contains(&words) {
        return Err(CoreError::InvalidInput("passphrase must be 4 to 20 words"));
    }
    let list: Vec<&str> = WORDLIST.lines().collect();
    let longest = list.iter().map(|word| word.len()).max().unwrap_or(0);

    // Room for the longest words, so that the buffer never grows.
    let capacity = words * longest + (words - 1) * sep.len_utf8();
    let mut phrase = Zeroizing::new(String::with_capacity(capacity));
    for i in 0..words {
        if i > 0 {
            phrase.push(sep);
        }
        phrase.push_str(list[uniform_below(list.len() as u32, random_u32) as usize]);
    }
    Ok(phrase)
}

fn random_u32() -> u32 {
    getrandom::u32().expect("operating system random number generator failed")
}

/// Returns a number under `n`, uniform if `next` is. `n` must not be zero.
///
/// The values of `next` above the last whole multiple of `n` are drawn again,
/// because reducing them would favour the small remainders.
fn uniform_below(n: u32, mut next: impl FnMut() -> u32) -> u32 {
    // 2^32 modulo `n`, without leaving `u32`.
    let excess = (u32::MAX % n + 1) % n;
    loop {
        let value = next();
        if value <= u32::MAX - excess {
            return value % n;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use sha2::{Digest, Sha256};

    use super::*;

    const WORDLIST_SHA256: &str =
        "6d557f0693958fb5e650b68b5bee585eb82cf4da32965505c789e924743bc522";

    fn opts(length: usize) -> CharsetOpts {
        CharsetOpts {
            length,
            ..CharsetOpts::default()
        }
    }

    fn only(lower: bool, upper: bool, digits: bool, symbols: bool) -> CharsetOpts {
        CharsetOpts {
            length: 8,
            lower,
            upper,
            digits,
            symbols,
        }
    }

    #[test]
    fn wordlist_has_7776_unique_words_and_pinned_hash() {
        let hash: String = Sha256::digest(WORDLIST.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(hash, WORDLIST_SHA256);
        let words: Vec<&str> = WORDLIST.lines().collect();
        assert_eq!(words.len(), 7776);
        assert_eq!(words.iter().collect::<HashSet<_>>().len(), 7776);
        assert!(
            words.iter().all(|word| !word.is_empty()
                && word.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'))
        );
    }

    #[test]
    fn password_length_and_classes() {
        let all = CharsetOpts::default();
        assert_eq!(all, opts(20));
        assert!(all.lower && all.upper && all.digits && all.symbols);
        // Short passwords miss a class often, so many of them exercise the redraw.
        for length in [8, 20, 128] {
            for _ in 0..200 {
                let password = generate_password(&opts(length)).unwrap();
                assert_eq!(password.len(), length);
                assert_eq!(password.capacity(), length, "the buffer grew");
                assert!(password.bytes().any(|b| b.is_ascii_lowercase()));
                assert!(password.bytes().any(|b| b.is_ascii_uppercase()));
                assert!(password.bytes().any(|b| b.is_ascii_digit()));
                assert!(password.bytes().any(|b| b.is_ascii_punctuation()));
                assert!(password.bytes().all(|b| b.is_ascii_graphic()));
            }
        }
        for _ in 0..200 {
            let lower = generate_password(&only(true, false, false, false)).unwrap();
            assert!(lower.bytes().all(|b| b.is_ascii_lowercase()));
            let upper = generate_password(&only(false, true, false, false)).unwrap();
            assert!(upper.bytes().all(|b| b.is_ascii_uppercase()));
            let digits = generate_password(&only(false, false, true, false)).unwrap();
            assert!(digits.bytes().all(|b| b.is_ascii_digit()));
            let symbols = generate_password(&only(false, false, false, true)).unwrap();
            assert!(symbols.bytes().all(|b| b.is_ascii_punctuation()));
        }
    }

    #[test]
    fn password_missing_a_class_is_redrawn_whole() {
        let o = only(true, false, true, false);
        // Alphabet: 26 letters, then 10 digits. Eight letters, then a password
        // whose only digit is in the middle.
        let second = [1, 2, 3, 26, 4, 5, 6, 7];
        let mut draws = [0; 8].into_iter().chain(second);
        let password = password_with(&o, |n| {
            assert_eq!(n, 36);
            draws.next().unwrap()
        })
        .unwrap();
        assert_eq!(password.as_str(), "bcd0efgh");
        assert_eq!(draws.next(), None);
    }

    #[test]
    fn password_rejects_all_classes_off() {
        assert!(matches!(
            generate_password(&only(false, false, false, false)),
            Err(CoreError::InvalidInput("no character class is enabled"))
        ));
    }

    #[test]
    fn password_rejects_len_7_and_129() {
        for length in [0, 7, 129, usize::MAX] {
            assert!(matches!(
                generate_password(&opts(length)),
                Err(CoreError::InvalidInput("password length must be 8 to 128"))
            ));
        }
    }

    #[test]
    fn passphrase_word_count() {
        let known: HashSet<&str> = WORDLIST.lines().collect();
        for count in [4, 6, 20] {
            let phrase = generate_passphrase(count, '|').unwrap();
            let words: Vec<&str> = phrase.split('|').collect();
            assert_eq!(words.len(), count);
            assert!(words.iter().all(|word| known.contains(word)));
            // Twenty equal draws from 7776 words do not happen by chance.
            if count == 20 {
                assert!(words.iter().collect::<HashSet<_>>().len() > 1);
            }
        }
        // A separator of several bytes must not make the buffer grow.
        let phrase = generate_passphrase(20, '\u{1F512}').unwrap();
        assert_eq!(phrase.split('\u{1F512}').count(), 20);
        assert_eq!(phrase.capacity(), 20 * 9 + 19 * 4, "the buffer grew");
    }

    #[test]
    fn passphrase_rejects_3_and_21_words() {
        for count in [0, 3, 21, usize::MAX] {
            assert!(matches!(
                generate_passphrase(count, ' '),
                Err(CoreError::InvalidInput("passphrase must be 4 to 20 words"))
            ));
        }
    }

    #[test]
    fn sampler_no_obvious_bias() {
        let mut counts = [0u32; 10];
        for _ in 0..20_000 {
            counts[uniform_below(10, random_u32) as usize] += 1;
        }
        assert!(
            counts.iter().all(|c| (1700..=2300).contains(c)),
            "{counts:?}"
        );
    }

    #[test]
    fn sampler_rejects_the_incomplete_last_block() {
        // 2^32 = 429_496_729 * 10 + 6: the top six values would favour 0..=5.
        for biased in [u32::MAX - 5, u32::MAX] {
            let mut draws = [biased, 7].into_iter();
            assert_eq!(uniform_below(10, || draws.next().unwrap()), 7);
        }
        assert_eq!(uniform_below(10, || u32::MAX - 6), 9);
        // A power of two divides 2^32, so nothing is rejected.
        assert_eq!(uniform_below(16, || u32::MAX), 15);
        assert_eq!(uniform_below(1, || u32::MAX), 0);
    }
}
