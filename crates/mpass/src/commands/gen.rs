//! `gen`: a password or passphrase that is not stored.

use maurus_core::{CharsetOpts, generate_passphrase, generate_password};

use super::copy;
use crate::cli::GenArgs;
use crate::error::CliError;
use crate::render::{print_first, safe, warn};

/// Characters of a password.
pub const DEFAULT_LENGTH: usize = 20;
/// Words of a passphrase, as clap wants it.
pub const DEFAULT_WORDS: &str = "6";

/// Below this, in bits, the user is warned.
const WEAK: f64 = 60.0;
/// The number of words and of symbols that the generators draw from.
const WORD_COUNT: f64 = 7776.0;
const SYMBOL_COUNT: u32 = 28;

pub fn run(args: &GenArgs) -> Result<(), CliError> {
    let (generated, bits) = match args.words {
        Some(words) => (
            generate_passphrase(words, ' ')?,
            words as f64 * WORD_COUNT.log2(),
        ),
        None => {
            let opts = CharsetOpts {
                length: args.length,
                lower: true,
                upper: !args.no_upper,
                digits: !args.no_digits,
                symbols: !args.no_symbols,
            };
            (generate_password(&opts)?, password_bits(&opts))
        }
    };
    if bits < WEAK {
        warn(&[
            &"warning: this is weak, with only about ",
            &safe(&format!("{bits:.0}")),
            &" bits of randomness; make it longer for anything important",
        ]);
    }
    if args.copy {
        let what = if args.words.is_some() {
            "a new passphrase, which is stored nowhere else"
        } else {
            "a new password, which is stored nowhere else"
        };
        return copy(&generated, &safe(what), "`mpass gen` without --copy");
    }
    print_first(&safe(&generated))
}

/// The entropy of a generated password, in bits.
///
/// All passwords with a character of each class are equally likely. How many
/// of all there are, by inclusion and exclusion: for each set of classes, the
/// share of passwords that avoid it.
fn password_bits(opts: &CharsetOpts) -> f64 {
    let sizes: Vec<u32> = [
        (opts.lower, 26),
        (opts.upper, 26),
        (opts.digits, 10),
        (opts.symbols, SYMBOL_COUNT),
    ]
    .into_iter()
    .filter_map(|(enabled, size)| enabled.then_some(size))
    .collect();
    let all = f64::from(sizes.iter().sum::<u32>());
    let length = opts.length as f64;
    let covering: f64 = (0..1u32 << sizes.len())
        .map(|set| {
            let avoided = (0..sizes.len()).filter(|i| set >> i & 1 == 1);
            let avoided: u32 = avoided.map(|i| sizes[i]).sum();
            let share = ((all - f64::from(avoided)) / all).powf(length);
            if set.count_ones() % 2 == 0 {
                share
            } else {
                -share
            }
        })
        .sum();
    length * all.log2() + covering.log2()
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    fn opts(length: usize, upper: bool, digits: bool, symbols: bool) -> CharsetOpts {
        CharsetOpts {
            length,
            lower: true,
            upper,
            digits,
            symbols,
        }
    }

    #[test]
    fn defaults_are_those_of_the_generator() {
        assert_eq!(CharsetOpts::default().length, DEFAULT_LENGTH);
        assert!(password_bits(&CharsetOpts::default()) > 120.0);
    }

    #[test]
    fn bits_of_a_password() {
        let close = |opts, bits: f64| {
            let got = password_bits(&opts);
            assert!((got - bits).abs() < 0.001, "{got}");
        };
        // One class: 26^8.
        close(opts(8, false, false, false), 8.0 * 26f64.log2());
        // Two of the same size: 52^8 less the two that use only one.
        let count = 52f64.powi(8) - 2.0 * 26f64.powi(8);
        close(opts(8, true, false, false), count.log2());
        // Exactly 64^10, 60 bits, if passwords without a digit or without a
        // symbol were not left out.
        assert!(password_bits(&opts(10, false, true, true)) < WEAK);
        assert!(password_bits(&opts(11, false, true, true)) > WEAK);
    }

    /// The numbers here follow those of the generators.
    #[test]
    fn alphabet_sizes_are_right() {
        let opts = opts(128, false, false, true);
        let mut seen = HashSet::new();
        for _ in 0..200 {
            let password = generate_password(&opts).unwrap();
            seen.extend(password.chars().filter(char::is_ascii_punctuation));
        }
        assert_eq!(seen.len(), SYMBOL_COUNT as usize);
    }
}
