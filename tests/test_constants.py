# Copyright IBM Corp. 2025, 2026
# SPDX-License-Identifier: MPL-2.0

"""Tests for vault_envelope._constants — verifies byte-exact alignment with Go SDK."""

from vault_envelope._constants import (
    ALGORITHM_NAME,
    DEFAULT_CIPHERTEXT_SEGMENT_SIZE,
    DEFAULT_HKDF_ALGO,
    MAGIC,
    VERSION,
)


def test_magic_bytes() -> None:
    # Go: var MAGIC = []byte("VEE✉") → [0x56, 0x45, 0x45, 0xe2, 0x9c, 0x89]
    assert list(MAGIC) == [0x56, 0x45, 0x45, 0xE2, 0x9C, 0x89]
    assert len(MAGIC) == 6


def test_version() -> None:
    assert VERSION == 1


def test_algorithm_name() -> None:
    assert ALGORITHM_NAME == "OAE2-AES256-GCM96-HKDF"


def test_default_hkdf_algo() -> None:
    assert DEFAULT_HKDF_ALGO == "SHA256"


def test_default_ciphertext_segment_size() -> None:
    assert DEFAULT_CIPHERTEXT_SEGMENT_SIZE == 1_024_768
