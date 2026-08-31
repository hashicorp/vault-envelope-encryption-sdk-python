#!/usr/bin/env python3.12
# Copyright IBM Corp. 2025, 2026
# SPDX-License-Identifier: MPL-2.0
"""Step 2 — Wire-format constants.

Verifies that all SDK constants are byte-identical to the Go SDK values.
"""

from vault_envelope._constants import (
    ALGORITHM_NAME,
    DEFAULT_CIPHERTEXT_SEGMENT_SIZE,
    DEFAULT_HKDF_ALGO,
    MAGIC,
    VERSION,
)

print("=== Step 2: Wire-format constants ===")

# Go: var MAGIC = []byte("VEE✉")  — "VEE" + U+2709 ENVELOPE in UTF-8 = 6 bytes
assert MAGIC == b"VEE\xe2\x9c\x89", f"MAGIC mismatch: {MAGIC!r}"
assert len(MAGIC) == 6, f"MAGIC must be 6 bytes, got {len(MAGIC)}"
print(f"OK: MAGIC = {MAGIC!r} (6 bytes)")

# Go: const VERSION = 1
assert VERSION == 1, f"VERSION mismatch: {VERSION}"
print(f"OK: VERSION = {VERSION}")

# Go: const algorithmName = "OAE2-AES256-GCM96-HKDF"
assert ALGORITHM_NAME == "OAE2-AES256-GCM96-HKDF", (
    f"ALGORITHM_NAME mismatch: {ALGORITHM_NAME}"
)
print(f"OK: ALGORITHM_NAME = {ALGORITHM_NAME!r}")

# Go: const defaultHkdfAlgo = "SHA256"
assert DEFAULT_HKDF_ALGO == "SHA256", f"DEFAULT_HKDF_ALGO mismatch: {DEFAULT_HKDF_ALGO}"
print(f"OK: DEFAULT_HKDF_ALGO = {DEFAULT_HKDF_ALGO!r}")

# Go: const defaultCiphertextSegmentSize = 1024768
assert DEFAULT_CIPHERTEXT_SEGMENT_SIZE == 1_024_768, (
    f"DEFAULT_CIPHERTEXT_SEGMENT_SIZE mismatch: {DEFAULT_CIPHERTEXT_SEGMENT_SIZE}"
)
print(f"OK: DEFAULT_CIPHERTEXT_SEGMENT_SIZE = {DEFAULT_CIPHERTEXT_SEGMENT_SIZE}")

print("PASS: step2_constants")
