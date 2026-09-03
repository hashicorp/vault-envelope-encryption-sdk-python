#!/usr/bin/env python3.12
# Copyright IBM Corp. 2025, 2026
# SPDX-License-Identifier: MPL-2.0
"""Step 6 (Python side) — Cross-language: read Go-produced ciphertext from stdin
and decrypt it using the Python SDK's make_streaming_aead().

Protocol (shared with step6_cross_language.go):
  stdin line 1: hex-encoded DEK
  stdin line 2: hex-encoded AAD
  stdin line 3: hex-encoded ciphertext (raw tink streaming bytes, no SDK preamble)

Prints "PASS: step6_cross_language" on success, exits non-zero on failure.
"""

import io
import sys

from vault_envelope._crypto import make_streaming_aead

print("=== Step 6 (Python): Cross-language Go→Python decryption ===")

lines = sys.stdin.read().strip().splitlines()
assert len(lines) == 3, f"expected 3 lines from Go, got {len(lines)}"

dek = bytes.fromhex(lines[0].strip())
aad = bytes.fromhex(lines[1].strip())
ciphertext = bytes.fromhex(lines[2].strip())

print(
    f"OK: received DEK ({len(dek)} bytes), AAD ({len(aad)} bytes), ciphertext ({len(ciphertext)} bytes)"
)

sa = make_streaming_aead(dek)
dec = sa.new_decrypting_stream(io.BufferedReader(io.BytesIO(ciphertext)), aad)
plaintext = dec.read()

expected = b"cross-language compatibility test: Go encrypted, Python decrypted"
assert plaintext == expected, (
    f"plaintext mismatch:\n  got:      {plaintext!r}\n  expected: {expected!r}"
)
print(f"OK: decrypted plaintext = {plaintext!r}")

print("PASS: step6_cross_language")
