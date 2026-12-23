# Vendored data

## `common_passwords.txt`

The 29,951 passwords of at least 12 characters among the 1,000,000 most common
ones of the Pwdb collection of leaked credentials. One a line, LF line endings,
folded (NFC, then lower case), without duplicates, sorted by code point. Shorter
ones are left out because `mpass` refuses them anyway.

- SHA-256: `0d75be02a919695eaf6bfcd5efa477d5ed5bb222c17b8a70870135044f3e3815`
  (pinned by a test in `src/prompt.rs`)
- Built by: `tools/data/common_passwords.py`, which pins the commit and the
  SHA-256 of its source
- Source: `Passwords/Common-Credentials/Pwdb_top-1000000.txt` of
  `danielmiessler/SecLists`, release 2026.2, commit
  `145f1f45ba7bc5fd6b3966d3a79bf95654deb20e`, SHA-256
  `e9a88f67aafe65496682dc374559ee714e978bee50314767494c3e37a18c9fc8`
- License: MIT, Copyright (c) 2018 Daniel Miessler
- Origin: the Pwdb project, `ignis-sec/Pwdb-Public`, MIT, Copyright (c) 2020 Ata
  Hakçıl. Its license is in `common_passwords.LICENSE`; the text of the SecLists
  license is the same apart from the copyright line.
- Retrieved: 2026-12-23, over HTTPS from raw.githubusercontent.com

The entries are leaked passwords, not secrets of this project. The few that are
not ASCII are garbled text from the source, kept as they are.

To build it again, download the source from the address in the script and run
from the repository root:

    python3 -I tools/data/common_passwords.py SOURCE crates/mpass/data/common_passwords.txt
