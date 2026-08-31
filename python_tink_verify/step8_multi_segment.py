#!/usr/bin/env python3.12
# Copyright IBM Corp. 2025, 2026
# SPDX-License-Identifier: MPL-2.0
"""Step 8 — Multi-segment streaming.

Verifies that payloads larger than one ciphertext segment (1_024_768 bytes)
encrypt and decrypt correctly. This catches any off-by-one or segment
boundary bugs in the streaming implementation.
"""

import io
import os

from vault_envelope._constants import DEFAULT_CIPHERTEXT_SEGMENT_SIZE
from vault_envelope._crypto import make_streaming_aead

print("=== Step 8: Multi-segment streaming ===")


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


def roundtrip(dek: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    sa = make_streaming_aead(dek)
    sink = _Sink()
    enc = sa.new_encrypting_stream(io.BufferedWriter(sink), aad)
    enc.write(plaintext)
    enc.close()
    ciphertext = sink.getvalue()
    dec = sa.new_decrypting_stream(io.BufferedReader(io.BytesIO(ciphertext)), aad)
    return dec.read()


dek = os.urandom(32)
segment = DEFAULT_CIPHERTEXT_SEGMENT_SIZE  # 1_024_768

# --- Exactly one segment ---
pt1 = os.urandom(segment)
result = roundtrip(dek, pt1, aad=b"seg1")
assert result == pt1, "single-segment round-trip failed"
print(f"OK: single segment ({segment} bytes) round-trip passed")

# --- Slightly more than one segment (crosses boundary) ---
pt2 = os.urandom(segment + 1)
result = roundtrip(dek, pt2, aad=b"seg2")
assert result == pt2, "segment-boundary round-trip failed"
print(f"OK: segment+1 ({segment + 1} bytes) boundary round-trip passed")

# --- Three full segments ---
pt3 = os.urandom(segment * 3)
result = roundtrip(dek, pt3, aad=b"seg3")
assert result == pt3, "three-segment round-trip failed"
print(f"OK: three segments ({segment * 3} bytes) round-trip passed")

# --- Small payload (well under one segment) ---
pt4 = b"small payload"
result = roundtrip(dek, pt4, aad=b"seg4")
assert result == pt4, "small-payload round-trip failed"
print(f"OK: small payload ({len(pt4)} bytes) round-trip passed")

print("PASS: step8_multi_segment")
