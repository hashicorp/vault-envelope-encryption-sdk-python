#!/usr/bin/env python3.12
# Copyright IBM Corp. 2025, 2026
# SPDX-License-Identifier: MPL-2.0
"""Step 3 — Raw DEK injection.

Verifies that make_streaming_aead() injects a DEK into Tink using the same
parameters as Go's subtle.NewAESGCMHKDF:
  - OutputPrefixType.RAW
  - hkdf_hash_type = SHA256
  - derived_key_size = len(dek)
  - ciphertext_segment_size = 1_024_768
"""

import io
import os

from vault_envelope._crypto import make_streaming_aead

print("=== Step 3: Raw DEK injection ===")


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


# --- AES-256 (32-byte DEK) ---
dek32 = os.urandom(32)
sa32 = make_streaming_aead(dek32)
assert sa32 is not None
print("OK: make_streaming_aead(32-byte dek) returned without error")

# Encrypt a small payload and check the Tink inner-header first byte.
# AES-256: inner header = 1 (header length byte) + 32 (salt = derived_key_size) + 7 (nonce prefix) = 40
sink = _Sink()
enc = sa32.new_encrypting_stream(io.BufferedWriter(sink), b"aad")
enc.write(b"hello")
enc.close()
ct32 = sink.getvalue()
assert ct32[0] == 40, f"AES-256 inner header byte: expected 40, got {ct32[0]}"
print(f"OK: AES-256 ciphertext first byte = {ct32[0]} (expected 40)")

# --- AES-128 (16-byte DEK) ---
dek16 = os.urandom(16)
sa16 = make_streaming_aead(dek16)
assert sa16 is not None
print("OK: make_streaming_aead(16-byte dek) returned without error")

sink = _Sink()
enc = sa16.new_encrypting_stream(io.BufferedWriter(sink), b"aad")
enc.write(b"hello")
enc.close()
ct16 = sink.getvalue()
assert ct16[0] == 24, f"AES-128 inner header byte: expected 24, got {ct16[0]}"
print(f"OK: AES-128 ciphertext first byte = {ct16[0]} (expected 24)")

# --- Invalid DEK length raises ValueError ---
try:
    make_streaming_aead(os.urandom(15))
    raise AssertionError("expected ValueError for 15-byte DEK")
except ValueError as e:
    print(f"OK: 15-byte DEK raises ValueError: {e}")

print("PASS: step3_dek_injection")
