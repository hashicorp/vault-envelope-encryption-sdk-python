# Copyright IBM Corp. 2026
# SPDX-License-Identifier: MPL-2.0

"""Large-file streaming tests through the public SDK API.

Verifies that new_encrypting_stream / new_decrypting_stream correctly handle
payloads at and across the Tink segment boundary
(DEFAULT_CIPHERTEXT_SEGMENT_SIZE = 1_024_768 bytes).

These tests use a Vault-free MockKeyProvider so they run in the regular
``make test`` unit-test job as well as the acceptance job.

Test matrix (from the PR 6 delivery plan):

    Test                              Plaintext bytes   Notes
    ─────────────────────────────── ─────────────────  ──────────────────────
    test_large_file_tiny              1                 well under one segment
    test_large_file_exact_one_segment 1_024_752         header overhead fills
                                                        exactly one segment
    test_large_file_cross_segment_boundary 1_024_753   crosses boundary by 1 B
    test_large_file_three_segments    3_074_256         ~3 MB / 3 segments
    test_large_file_file_to_file      ~2 MB             chunk-read 64 KB at a time

Mirror of Go test TestEncryptDecrypt large-payload variant and
python_tink_verify/step8_multi_segment.py (which tests the raw tink layer).
These tests exercise the full SDK path including the proto header.
"""

from __future__ import annotations

import io
import os

from vault_envelope._constants import DEFAULT_CIPHERTEXT_SEGMENT_SIZE
from vault_envelope._proto.envelope_encryption_pb2 import KeyData
from vault_envelope._streams import new_decrypting_stream, new_encrypting_stream
from vault_envelope.key_provider import KeyPair, KeyProvider

# ── MockKeyProvider ───────────────────────────────────────────────────────────


class _MockKeyProvider(KeyProvider):
    """Vault-free test double.

    A fixed DEK supplied at construction is used for both encrypt and decrypt,
    so a single instance can serve a full round-trip without any Vault calls.
    """

    _KEY_NAME = "mock-key"
    _BACKEND = "transit"
    _KEY_VERSION = 1

    def __init__(self, dek: bytes) -> None:
        self._dek = dek
        self._edk = b"\xfa\xce\xed\xc0"  # arbitrary fake EDK bytes

    def get_key_pair(self) -> KeyPair:
        return KeyPair(key_version=self._KEY_VERSION, edk=self._edk, dek=self._dek)

    def decrypt_data_key(self, edk: str) -> bytes:
        return self._dek

    def get_key_data(self) -> KeyData:
        return KeyData(
            mount_path=self._BACKEND,
            key_name=self._KEY_NAME,
            key_version=self._KEY_VERSION,
        )


# ── _Sink helper ──────────────────────────────────────────────────────────────


class _Sink(io.RawIOBase):
    """Write-only buffer that stays open after tink calls close()."""

    def __init__(self) -> None:
        self._buf = io.BytesIO()

    def write(self, b: bytes | bytearray | memoryview) -> int:  # type: ignore[override]
        n = self._buf.write(bytes(b))
        return n if n is not None else 0

    def writable(self) -> bool:
        return True

    def readable(self) -> bool:
        return False

    def close(self) -> None:
        pass

    def getvalue(self) -> bytes:
        return self._buf.getvalue()


# ── round-trip helper ─────────────────────────────────────────────────────────


def _roundtrip(plaintext: bytes) -> bytes:
    """Encrypt then decrypt *plaintext* with a fresh random DEK; return recovered."""
    kp = _MockKeyProvider(dek=os.urandom(32))
    sink = _Sink()
    with new_encrypting_stream(kp, sink) as w:  # type: ignore[arg-type]
        w.write(plaintext)
    ciphertext = sink.getvalue()

    reader, _ = new_decrypting_stream(kp, io.BytesIO(ciphertext))
    return reader.read()  # type: ignore[return-value]


# ── Tests ─────────────────────────────────────────────────────────────────────

_SEG = DEFAULT_CIPHERTEXT_SEGMENT_SIZE  # 1_024_768


def test_large_file_tiny() -> None:
    """Single byte — well under one segment."""
    plaintext = b"x"
    assert _roundtrip(plaintext) == plaintext


def test_large_file_exact_one_segment() -> None:
    """1_024_752 bytes — the header overhead fills exactly one Tink segment.

    The exact boundary value comes from the PR 6 delivery plan.
    """
    plaintext = os.urandom(1_024_752)
    assert _roundtrip(plaintext) == plaintext


def test_large_file_cross_segment_boundary() -> None:
    """1_024_753 bytes — one byte past the first segment boundary."""
    plaintext = os.urandom(1_024_753)
    assert _roundtrip(plaintext) == plaintext


def test_large_file_three_segments() -> None:
    """3_074_256 bytes (~3 MB) — spans three full Tink segments."""
    plaintext = os.urandom(3_074_256)
    assert _roundtrip(plaintext) == plaintext


def test_large_file_file_to_file() -> None:
    """~2 MB plaintext read from a source stream in 64 KB chunks.

    Simulates file-to-file streaming: the caller feeds the encrypting stream
    in chunks (as if reading from disk) rather than writing the whole payload
    at once.  Correctness is confirmed by asserting the decrypted output equals
    the original bytes.
    """
    chunk_size = 64 * 1024  # 64 KB
    plaintext = os.urandom(2 * _SEG)  # ~2 MB → 2 segments

    kp = _MockKeyProvider(dek=os.urandom(32))
    sink = _Sink()

    # Encrypt in 64 KB chunks.
    src = io.BytesIO(plaintext)
    with new_encrypting_stream(kp, sink) as w:  # type: ignore[arg-type]
        while True:
            chunk = src.read(chunk_size)
            if not chunk:
                break
            w.write(chunk)

    ciphertext = sink.getvalue()
    reader, _ = new_decrypting_stream(kp, io.BytesIO(ciphertext))
    recovered = reader.read()

    assert recovered == plaintext
