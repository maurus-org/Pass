#!/usr/bin/env python3
"""Independent vectors for the Secret Key display form (maurus-crypto
`secret_key.rs`): Crockford base32 of the 16 bytes (2 zero padding bits) and
a checksum of N mod 1021, where N is the key as a 128-bit big-endian integer,
written as 2 symbols (high 5 bits first).

How to run (standard library only):
    python3 tools/vectors/secret_key.py
"""

ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def display(key: bytes) -> str:
    n = int.from_bytes(key, "big") << 2
    data = "".join(ALPHABET[(n >> (5 * (25 - i))) & 31] for i in range(26))
    c = int.from_bytes(key, "big") % 1021
    groups = [data[0:6], data[6:11], data[11:16], data[16:21], data[21:26]]
    return "-".join(["M1", *groups, ALPHABET[c >> 5] + ALPHABET[c & 31]])


for key in [bytes(16), bytes([0xFF] * 16), bytes([0xA5] * 16), b"0123456789abcdef"]:
    print(key.hex(), display(key))
