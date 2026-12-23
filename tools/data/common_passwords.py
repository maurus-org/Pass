#!/usr/bin/env python3
"""Builds crates/mpass/data/common_passwords.txt.

Usage: python3 -I tools/data/common_passwords.py SOURCE OUTPUT

SOURCE is the file at SOURCE_URL, downloaded beforehand. It is refused unless
its SHA-256 is the one pinned here. Only the standard library is used.

Kept are the entries of at least 12 characters after NFC normalisation, because
`mpass` refuses anything shorter before it looks at the list. They are folded as
`mpass` folds a password (NFC, then each character in lower case),
deduplicated and sorted by code point. Entries with control characters are left
out: they cannot be typed at a prompt.
"""

import hashlib
import sys
import unicodedata

SOURCE_COMMIT = "145f1f45ba7bc5fd6b3966d3a79bf95654deb20e"  # release 2026.2
SOURCE_URL = (
    "https://raw.githubusercontent.com/danielmiessler/SecLists/"
    + SOURCE_COMMIT
    + "/Passwords/Common-Credentials/Pwdb_top-1000000.txt"
)
SOURCE_SHA256 = "e9a88f67aafe65496682dc374559ee714e978bee50314767494c3e37a18c9fc8"
MIN_CHARS = 12


def main() -> None:
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    with open(sys.argv[1], "rb") as file:
        source = file.read()
    if hashlib.sha256(source).hexdigest() != SOURCE_SHA256:
        sys.exit(f"{sys.argv[1]} is not the pinned file; get it from {SOURCE_URL}")

    kept = set()
    for line in source.decode("utf-8").split("\n"):
        text = unicodedata.normalize("NFC", line)
        if len(text) < MIN_CHARS:
            continue
        if any(unicodedata.category(char) == "Cc" for char in text):
            continue
        # One character at a time, like `char::to_lowercase` in Rust: lowering
        # a whole string treats a final sigma differently.
        kept.add("".join(char.lower() for char in text))

    output = "".join(entry + "\n" for entry in sorted(kept)).encode("utf-8")
    with open(sys.argv[2], "wb") as file:
        file.write(output)
    print(f"{len(kept)} entries, {len(output)} bytes")
    print(f"SHA-256 {hashlib.sha256(output).hexdigest()}")


if __name__ == "__main__":
    main()
