#!/usr/bin/env python3
"""Independent test vector for maurus-crypto `kdf::derive`.

Recomputes the `derive_test_vector*` tests in crates/maurus-crypto/src/kdf.rs
with implementations that share no code with the Rust crate.

How to run:
    python3 -m venv venv
    ./venv/bin/pip install argon2-cffi cryptography
    ./venv/bin/python tools/vectors/derive.py

It prints the hex of `kek` and `auth_key` for each vector; the Rust tests of
the same names assert these values.

Derivation (design spec section 7.1):
    ikm  = Argon2id v0x13(password = NFC(UTF-8), salt, m, t, p, 32 bytes)
    prk  = HKDF-Extract(SHA-256, salt = secret_key, ikm)
    kek      = HKDF-Expand(prk, "maurus/kek/v1", 32)
    auth_key = HKDF-Expand(prk, "maurus/auth/v1", 32)
"""

import unicodedata

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

VECTORS = [
    # name, password (as given, before NFC), salt, secret key, m_kib, t, p
    ("derive_test_vector", "correct horse", bytes([1] * 16), bytes([2] * 16), 65536, 3, 1),
    # Non-NFC input ("e" + U+0301 COMBINING ACUTE) and 4 lanes.
    ("derive_test_vector_multilane_nfc", "cafe\u0301", bytes([3] * 16), bytes([4] * 16), 73728, 4, 4),
]


def derive(password: str, salt: bytes, secret_key: bytes, m_kib: int, t: int, p: int):
    ikm = hash_secret_raw(
        secret=unicodedata.normalize("NFC", password).encode("utf-8"),
        salt=salt,
        time_cost=t,
        memory_cost=m_kib,
        parallelism=p,
        hash_len=32,
        type=Type.ID,
        version=0x13,
    )

    def expand(info: bytes) -> bytes:
        return HKDF(
            algorithm=hashes.SHA256(), length=32, salt=secret_key, info=info
        ).derive(ikm)

    return ikm, expand(b"maurus/kek/v1"), expand(b"maurus/auth/v1")


def main() -> None:
    for name, *args in VECTORS:
        ikm, kek, auth_key = derive(*args)
        print(f"{name}:")
        print("  argon2id:", ikm.hex())
        print("  kek:     ", kek.hex())
        print("  auth_key:", auth_key.hex())


if __name__ == "__main__":
    main()
