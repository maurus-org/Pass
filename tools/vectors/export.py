#!/usr/bin/env python3
"""Independent test vectors for the encrypted export.

Recomputes `derive_export_key_test_vector*` in crates/maurus-crypto/src/kdf.rs
and `export_test_vector` in crates/maurus-core/src/export.rs with
implementations that share no code with the Rust crates. The encoding of the
items (postcard) is written out by hand below.

How to run:
    python3 -m venv venv
    ./venv/bin/pip install argon2-cffi cryptography pynacl
    ./venv/bin/python tools/vectors/export.py

It prints the hex of each key and of a whole export file; the Rust tests hold
these values.

Key (design spec section 9, plan task 13):
    ikm = Argon2id v0x13(password = NFC(UTF-8), salt, m, t, p, 32 bytes)
    key = HKDF(SHA-256, salt = none, ikm, "maurus/export-key/v1", 32)

File:
    header = "MPASSEXP" | u16 BE version (1) | u32 BE m, t, p | salt (16 bytes)
    file   = header | nonce (24 bytes) | XChaCha20-Poly1305(key, nonce,
             aad = lp("maurus/export/v1") | lp(header), postcard(vaults))
    where lp(x) = u32 BE length of x | x
"""

import struct
import unicodedata

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_encrypt

KEY_VECTORS = [
    # name, passphrase (as given, before NFC), salt, m_kib, t, p
    ("derive_export_key_test_vector", "correct horse", bytes([1] * 16), 65536, 3, 1),
    # Non-NFC input ("e" + U+0301 COMBINING ACUTE) and 4 lanes.
    ("derive_export_key_test_vector_multilane_nfc", "cafe\u0301", bytes([3] * 16), 73728, 4, 4),
]


def export_key(passphrase: str, salt: bytes, m_kib: int, t: int, p: int) -> bytes:
    ikm = hash_secret_raw(
        secret=unicodedata.normalize("NFC", passphrase).encode("utf-8"),
        salt=salt,
        time_cost=t,
        memory_cost=m_kib,
        parallelism=p,
        hash_len=32,
        type=Type.ID,
        version=0x13,
    )
    return HKDF(
        algorithm=hashes.SHA256(), length=32, salt=None, info=b"maurus/export-key/v1"
    ).derive(ikm)


# postcard: lengths and enum variants are LEB128 varints.


def varint(n: int) -> bytes:
    out = bytearray()
    while n >= 0x80:
        out.append(n & 0x7F | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out)


def text(s: str) -> bytes:
    raw = s.encode("utf-8")
    return varint(len(raw)) + raw


def seq(parts: list[bytes]) -> bytes:
    return varint(len(parts)) + b"".join(parts)


def option(value: bytes | None) -> bytes:
    return b"\x00" if value is None else b"\x01" + value


def login(username: str, password: str, urls: list[str], totp: str | None) -> bytes:
    return (
        varint(0)
        + text(username)
        + text(password)
        + seq([text(url) for url in urls])
        + option(None if totp is None else text(totp))
    )


NOTE = varint(1)


def item(title: str, kind: bytes, notes: str, fields: list[tuple[str, str, bool]]) -> bytes:
    encoded = [text(name) + text(value) + bytes([hidden]) for name, value, hidden in fields]
    return text(title) + kind + text(notes) + seq(encoded)


VAULTS = seq(
    [
        text("Personal")
        + seq(
            [
                item(
                    "Mail",
                    login(
                        "alice",
                        "p\u00e4ss \"1\"",
                        ["https://mail.example"],
                        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
                    ),
                    # Longer than 127 bytes, so that its length takes two.
                    "line 1\nline 2\n" + "n" * 130,
                    [("pin", "1234", True), ("plan", "free", False)],
                ),
                item("Wifi", NOTE, "in the hall", []),
            ]
        ),
        text("Work") + seq([]),
    ]
)


def lp(field: bytes) -> bytes:
    return struct.pack(">I", len(field)) + field


def export_file(passphrase: str, salt: bytes, nonce: bytes, m_kib: int, t: int, p: int) -> bytes:
    header = b"MPASSEXP" + struct.pack(">HIII", 1, m_kib, t, p) + salt
    aad = lp(b"maurus/export/v1") + lp(header)
    key = export_key(passphrase, salt, m_kib, t, p)
    return header + nonce + crypto_aead_xchacha20poly1305_ietf_encrypt(VAULTS, aad, nonce, key)


def main() -> None:
    for name, *args in KEY_VECTORS:
        print(f"{name}:")
        print("  key:", export_key(*args).hex())
    print("export_test_vector:")
    data = export_file("export passphrase", bytes([5] * 16), bytes([6] * 24), 65536, 3, 1)
    for start in range(0, len(data), 38):
        print("  ", data[start : start + 38].hex())


if __name__ == "__main__":
    main()
