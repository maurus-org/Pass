# Vendored data

## `eff_large_wordlist.txt`

The EFF large wordlist for passphrases: 7776 words, one a line, LF line
endings, without the dice roll numbers.

- SHA-256: `6d557f0693958fb5e650b68b5bee585eb82cf4da32965505c789e924743bc522`
  (pinned by a test in `src/generator.rs`)
- Author: Electronic Frontier Foundation, Joseph Bonneau, "EFF's New Wordlists
  for Random Passphrases", 2016,
  <https://www.eff.org/deeplinks/2016/07/new-wordlists-random-passphrases>
- License: Creative Commons Attribution 3.0,
  <https://creativecommons.org/licenses/by/3.0/us/>
- Changes: the dice roll numbers are left out. The words are unchanged.

The license covers this data file only. It is a recorded exception to the
permissive license list: `deny.toml` governs crates and is unchanged.

### Sources

www.eff.org was not reachable when the file was added (2026-12-23), so it was
taken from a published copy and compared with two others. After line endings
were normalised and roll numbers or Rust syntax removed, all three lists were
byte for byte identical.

1. Copied from: `res/eff/large.txt` in the crate `chbs` 0.1.1,
   <https://static.crates.io/crates/chbs/chbs-0.1.1.crate>
   (crate SHA-256 `45a7298287f1443f422d3f46e8ce9f855e75f0e43c06605adb4c52a262faeabd`).
2. Compared with: `diceware/wordlists/wordlist_en_eff.txt` of `ulif/diceware`,
   <https://raw.githubusercontent.com/ulif/diceware/master/diceware/wordlists/wordlist_en_eff.txt>
   (file SHA-256 `addd35536511597a02fa0a9ff1e5284677b8883b83e986e43f15a3db996b903e`).
3. Compared with: `src/eff_large_wordlist.rs` in the crate `eff-wordlist` 1.0.2,
   <https://static.crates.io/crates/eff-wordlist/eff-wordlist-1.0.2.crate>
   (crate SHA-256 `226cc2588a6b769f444d06dedd29a366ea92469edea1cef7873fbd76e5b34c24`).

Only the word list was taken. No code from these projects is used.
