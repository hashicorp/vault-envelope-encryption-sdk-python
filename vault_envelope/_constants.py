# Copyright IBM Corp. 2025, 2026
# SPDX-License-Identifier: MPL-2.0

"""Wire-format constants shared across the entire SDK.

All values are byte-identical to the Go SDK source in envelope_encryption.go
so blobs produced by either language are mutually decryptable.
"""

# Go: var MAGIC = []byte("VEE✉")  — "VEE" + U+2709 ENVELOPE in UTF-8 = 6 bytes
MAGIC: bytes = "VEE\u2709".encode("utf-8")

# Go: const VERSION = 1
VERSION: int = 1

# Go: const algorithmName = "OAE2-AES256-GCM96-HKDF"
ALGORITHM_NAME: str = "OAE2-AES256-GCM96-HKDF"

# Go: const defaultHkdfAlgo = "SHA256"
DEFAULT_HKDF_ALGO: str = "SHA256"

# Go: const defaultCiphertextSegmentSize = 1024768
DEFAULT_CIPHERTEXT_SEGMENT_SIZE: int = 1_024_768
