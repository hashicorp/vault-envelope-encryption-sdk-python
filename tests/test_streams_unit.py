# Copyright IBM Corp. 2026
# SPDX-License-Identifier: MPL-2.0

"""Unit tests for new_encrypting_stream() and new_decrypting_stream().

All tests run without a live Vault server using a local MockKeyProvider.
These tests verify the plan-specified canonical names in vault_envelope._streams.

Test cases mirror the PR 5 spec exactly:
  1. None provider → EncryptionError("key provider was nil")
  2. None dest    → EncryptionError("writer was nil")
  3. None src     → EncryptionError("reader was nil")
  4. Encrypt produces MAGIC prefix
  5. read_header() on raw output succeeds
  6. Header fields populated correctly
  7. omit_key_data=True → identifying fields absent, edk present
  8. Full round-trip: encrypt → decrypt → plaintext matches
"""

from __future__ import annotations

import io
import os

import pytest

from vault_envelope._constants import ALGORITHM_NAME, MAGIC
from vault_envelope._proto.envelope_encryption_pb2 import KeyData
from vault_envelope._streams import new_decrypting_stream, new_encrypting_stream
from vault_envelope.exceptions import EncryptionError
from vault_envelope.header import read_header
from vault_envelope.key_provider import KeyPair, KeyProvider

# ── MockKeyProvider ───────────────────────────────────────────────────────────


class MockKeyProvider(KeyProvider):
    """Vault-free test double for _streams.py unit tests.

    DEK is per-instance so round-trip tests can supply an explicit shared key.
    Mirrors the FakeKeyProvider pattern in test_encryption.py.
    """

    KEY_NAME = "mock-key"
    BACKEND = "transit"
    KEY_VERSION = 1

    def __init__(self, dek: bytes | None = None) -> None:
        self._dek = dek if dek is not None else os.urandom(32)
        self._edk = b"\xfa\xce\xed\xc0"  # arbitrary fake EDK bytes

    @property
    def dek(self) -> bytes:
        return self._dek

    def get_key_pair(self) -> KeyPair:
        return KeyPair(key_version=self.KEY_VERSION, edk=self._edk, dek=self._dek)

    def decrypt_data_key(self, edk: str) -> bytes:
        # Return the same DEK regardless of the EDK string (no Vault needed).
        return self._dek

    def get_key_data(self) -> KeyData:
        return KeyData(
            mount_path=self.BACKEND,
            key_name=self.KEY_NAME,
            key_version=self.KEY_VERSION,
        )


# ── _Sink helper ──────────────────────────────────────────────────────────────


class _Sink(io.RawIOBase):
    """Write-only buffer that stays open after tink calls close().

    Using plain BytesIO as the destination would raise ValueError on
    getvalue() after tink closes it; this wrapper makes close() a no-op.
    """

    def __init__(self) -> None:
        self._buf = io.BytesIO()

    def write(self, b: bytes | bytearray) -> int:  # type: ignore[override]
        return self._buf.write(b)

    def writable(self) -> bool:
        return True

    def readable(self) -> bool:
        return False

    def close(self) -> None:
        pass  # intentionally do not close the underlying buffer

    def getvalue(self) -> bytes:
        return self._buf.getvalue()


# ── helpers ───────────────────────────────────────────────────────────────────


def _encrypt(plaintext: bytes, kp: MockKeyProvider, **kwargs: object) -> bytes:
    """Encrypt *plaintext* with *kp* and return the raw ciphertext bytes."""
    sink = _Sink()
    with new_encrypting_stream(kp, sink, **kwargs) as w:  # type: ignore[arg-type]
        w.write(plaintext)
    return sink.getvalue()


# ── Test 1 — None provider raises EncryptionError ────────────────────────────


def test_none_provider_raises() -> None:
    """None key provider → EncryptionError('key provider was nil').

    Go: envelope_encryption.go line 62
    """
    with pytest.raises(EncryptionError, match="key provider was nil"):
        new_encrypting_stream(None, io.BytesIO())


# ── Test 2 — None dest raises EncryptionError ────────────────────────────────


def test_none_dest_raises() -> None:
    """None destination → EncryptionError('writer was nil').

    Go: envelope_encryption.go line 65
    """
    kp = MockKeyProvider()
    with pytest.raises(EncryptionError, match="writer was nil"):
        new_encrypting_stream(kp, None)


# ── Test 3 — None src raises EncryptionError ─────────────────────────────────


def test_none_src_raises() -> None:
    """None source → EncryptionError('reader was nil').

    Go: envelope_encryption.go line 160
    """
    kp = MockKeyProvider()
    with pytest.raises(EncryptionError, match="reader was nil"):
        new_decrypting_stream(kp, None)


# ── Test 4 — encrypted output starts with MAGIC ──────────────────────────────


def test_encrypt_produces_magic_prefix() -> None:
    """Ciphertext must start with the 6-byte MAGIC value."""
    kp = MockKeyProvider()
    ct = _encrypt(b"hello", kp)
    assert ct[:6] == MAGIC


# ── Test 5 — read_header() on raw output succeeds ────────────────────────────


def test_read_header_on_output_succeeds() -> None:
    """read_header() must parse the raw ciphertext without raising."""
    kp = MockKeyProvider()
    ct = _encrypt(b"hello", kp)
    hdr = read_header(io.BytesIO(ct))
    assert hdr is not None


# ── Test 6 — header fields populated correctly ───────────────────────────────


def test_header_fields_populated() -> None:
    """algorithm, key_name, and created must all be present in the header."""
    kp = MockKeyProvider()
    ct = _encrypt(b"x", kp)
    hdr = read_header(io.BytesIO(ct))

    assert hdr.v1.algorithm == ALGORITHM_NAME
    assert hdr.v1.key_data.key_name == MockKeyProvider.KEY_NAME
    assert hdr.v1.HasField("created")


# ── Test 7 — omit_key_data scrubs identifying fields ─────────────────────────


def test_omit_key_data_scrubs_fields() -> None:
    """With omit_key_data=True, mount_path/key_name/namespace absent; edk present."""
    dek = os.urandom(32)
    kp = MockKeyProvider(dek=dek)
    ct = _encrypt(b"private", kp, omit_key_data=True)

    # Parse via new_decrypting_stream to get the header
    reader, hdr = new_decrypting_stream(kp, io.BytesIO(ct))

    assert not hdr.v1.key_data.HasField("mount_path")
    assert not hdr.v1.key_data.HasField("key_name")
    assert not hdr.v1.key_data.HasField("namespace")
    # EDK must still be present so decryption works
    assert hdr.v1.key_data.edk != b""


# ── Test 8 — full round-trip encrypt → decrypt ───────────────────────────────


def test_round_trip() -> None:
    """new_encrypting_stream → new_decrypting_stream → plaintext matches.

    This is the only test that exercises both canonical _stream names
    end-to-end. Uses an explicit shared DEK so encrypt and decrypt agree.
    """
    dek = os.urandom(32)
    kp = MockKeyProvider(dek=dek)
    plaintext = b"test plaintext for round-trip"

    ct = _encrypt(plaintext, kp)

    reader, hdr = new_decrypting_stream(kp, io.BytesIO(ct))
    recovered = reader.read()

    assert recovered == plaintext
    assert hdr.v1.algorithm == ALGORITHM_NAME
