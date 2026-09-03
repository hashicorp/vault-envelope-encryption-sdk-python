#!/usr/bin/env python3.12
# Copyright IBM Corp. 2025, 2026
# SPDX-License-Identifier: MPL-2.0
"""Step 4 — Integrity checks.

Verifies that Tink rejects ciphertext when:
  - wrong AAD is supplied on decryption
  - ciphertext bytes are tampered
  - wrong DEK is used
"""

import io
import os

from tink.core import TinkError

from vault_envelope._crypto import make_streaming_aead

print("=== Step 4: Integrity checks ===")


class _Sink(io.RawIOBase):
    def __init__(self) -> None:
        self._buf = io.BytesIO()

    def write(self, b):
        return self._buf.write(b)

    def writable(self):
        return True

    def readable(self):
        return False

    def close(self):
        pass

    def getvalue(self):
        return self._buf.getvalue()


def encrypt(dek, plaintext, aad=b""):
    sa = make_streaming_aead(dek)
    sink = _Sink()
    enc = sa.new_encrypting_stream(io.BufferedWriter(sink), aad)
    enc.write(plaintext)
    enc.close()
    return sink.getvalue(), sa


def decrypt(sa, ciphertext, aad=b""):
    dec = sa.new_decrypting_stream(io.BufferedReader(io.BytesIO(ciphertext)), aad)
    return dec.read()


dek = os.urandom(32)
plaintext = b"integrity test payload"

# --- Correct AAD decrypts successfully ---
ct, sa = encrypt(dek, plaintext, aad=b"correct-aad")
result = decrypt(sa, ct, aad=b"correct-aad")
assert result == plaintext, f"round-trip failed: {result!r}"
print("OK: correct AAD decrypts successfully")

# --- Wrong AAD is rejected ---
try:
    decrypt(sa, ct, aad=b"wrong-aad")
    raise AssertionError("expected TinkError for wrong AAD")
except TinkError:
    print("OK: wrong AAD raises TinkError")

# --- Tampered ciphertext is rejected ---
tampered = bytearray(ct)
tampered[-5] ^= 0xFF  # flip bits near the end
try:
    decrypt(sa, bytes(tampered), aad=b"correct-aad")
    raise AssertionError("expected TinkError for tampered ciphertext")
except TinkError:
    print("OK: tampered ciphertext raises TinkError")

# --- Wrong DEK is rejected ---
wrong_dek = os.urandom(32)
sa_wrong = make_streaming_aead(wrong_dek)
try:
    decrypt(sa_wrong, ct, aad=b"correct-aad")
    raise AssertionError("expected TinkError for wrong DEK")
except TinkError:
    print("OK: wrong DEK raises TinkError")

print("PASS: step4_integrity")
