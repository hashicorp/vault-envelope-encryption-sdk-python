# Copyright IBM Corp. 2025, 2026
# SPDX-License-Identifier: MPL-2.0

"""Tests for vault_envelope.encryption — encrypt/decrypt API, error cases, round-trips."""

import io
import os
import struct

import pytest
from tink.core import TinkError

from vault_envelope._constants import MAGIC
from vault_envelope._proto.envelope_encryption_pb2 import KeyData
from vault_envelope.encryption import (
    EncryptingWriter,
    new_decrypting_reader,
    new_encrypting_writer,
)
from vault_envelope.exceptions import (
    EncryptionError,
    InvalidMagicError,
)
from vault_envelope.key_provider import KeyPair, KeyProvider

# ── FakeKeyProvider ───────────────────────────────────────────────────────────


class FakeKeyProvider(KeyProvider):
    """Vault-free test double.  Uses random bytes as DEK and a fixed fake EDK."""

    KEY_NAME = "fake-key"
    BACKEND = "transit"
    KEY_VERSION = 1

    def __init__(self, dek: bytes | None = None) -> None:
        # Use a fixed DEK if supplied (for round-trip tests), else random.
        self._dek = dek if dek is not None else os.urandom(32)
        self._edk = b"\xfa\xce\xed\xc0"  # arbitrary fake EDK bytes

    @property
    def dek(self) -> bytes:
        return self._dek

    def get_key_pair(self) -> KeyPair:
        return KeyPair(key_version=self.KEY_VERSION, edk=self._edk, dek=self._dek)

    def decrypt_data_key(self, edk: str) -> bytes:
        # In tests we just return the same DEK regardless of the EDK string.
        return self._dek

    def get_key_data(self) -> KeyData:
        return KeyData(
            mount_path=self.BACKEND,
            key_name=self.KEY_NAME,
            key_version=self.KEY_VERSION,
        )


# ── new_encrypting_writer error cases ─────────────────────────────────────────


def test_none_key_provider_raises_encryption_error() -> None:
    buf = io.BytesIO()
    with pytest.raises(EncryptionError, match="key provider was nil"):
        new_encrypting_writer(None, buf)


def test_none_dest_raises_encryption_error() -> None:
    kp = FakeKeyProvider()
    with pytest.raises(EncryptionError, match="writer was nil"):
        new_encrypting_writer(kp, None)


# ── basic write + context manager ─────────────────────────────────────────────


class _Sink(io.RawIOBase):
    """Write-only buffer that stays open after tink closes it."""

    def __init__(self) -> None:
        self._buf = io.BytesIO()

    def write(self, b: bytes | bytearray) -> int:  # type: ignore[override]
        return self._buf.write(b)

    def writable(self) -> bool:
        return True

    def readable(self) -> bool:
        return False

    def close(self) -> None:
        pass

    def getvalue(self) -> bytes:
        return self._buf.getvalue()


def _encrypt(plaintext: bytes, kp: FakeKeyProvider, aad: bytes = b"") -> bytes:
    sink = _Sink()
    with new_encrypting_writer(kp, sink, aad=aad) as w:  # type: ignore[arg-type]
        w.write(plaintext)
    return sink.getvalue()


def test_encrypting_writer_is_context_manager() -> None:
    kp = FakeKeyProvider()
    sink = _Sink()
    w = new_encrypting_writer(kp, sink)  # type: ignore[arg-type]
    assert isinstance(w, EncryptingWriter)
    w.write(b"hello")
    w.close()  # must not raise


def test_ciphertext_starts_with_magic() -> None:
    kp = FakeKeyProvider()
    ct = _encrypt(b"hello", kp)
    assert ct[:6] == MAGIC


def test_ciphertext_has_little_endian_length_prefix() -> None:
    kp = FakeKeyProvider()
    ct = _encrypt(b"hello", kp)
    (hdr_len,) = struct.unpack("<I", ct[6:10])
    assert hdr_len > 0
    assert 10 + hdr_len < len(ct)  # header must fit inside ciphertext


# ── full encrypt → decrypt round-trips ────────────────────────────────────────


def test_round_trip_no_aad() -> None:
    dek = os.urandom(32)
    kp = FakeKeyProvider(dek=dek)
    plaintext = b"vault envelope encryption round-trip test"

    ct = _encrypt(plaintext, kp)
    src = io.BytesIO(ct)
    reader, hdr = new_decrypting_reader(kp, src)
    result = reader.read()

    assert result == plaintext
    assert hdr.v1.algorithm == "OAE2-AES256-GCM96-HKDF"


def test_round_trip_with_aad() -> None:
    dek = os.urandom(32)
    kp = FakeKeyProvider(dek=dek)
    plaintext = b"secret data"
    aad = b"authenticated context"

    ct = _encrypt(plaintext, kp, aad=aad)
    src = io.BytesIO(ct)
    reader, _ = new_decrypting_reader(kp, src, aad=aad)
    assert reader.read() == plaintext


def test_round_trip_large_payload() -> None:
    dek = os.urandom(32)
    kp = FakeKeyProvider(dek=dek)
    plaintext = os.urandom(2 * 1024 * 1024)  # 2 MB — crosses a segment boundary

    ct = _encrypt(plaintext, kp)
    src = io.BytesIO(ct)
    reader, _ = new_decrypting_reader(kp, src)
    assert reader.read() == plaintext


def test_header_fields_written_correctly() -> None:
    dek = os.urandom(32)
    kp = FakeKeyProvider(dek=dek)
    ct = _encrypt(b"x", kp)
    src = io.BytesIO(ct)
    _, hdr = new_decrypting_reader(kp, src)

    assert hdr.v1.key_data.key_name == FakeKeyProvider.KEY_NAME
    assert hdr.v1.key_data.mount_path == FakeKeyProvider.BACKEND
    assert hdr.v1.key_data.key_version == FakeKeyProvider.KEY_VERSION
    assert hdr.v1.key_data.edk != b""


# ── omit_key_data ─────────────────────────────────────────────────────────────


def test_omit_key_data_scrubs_fields() -> None:
    dek = os.urandom(32)
    kp = FakeKeyProvider(dek=dek)

    # Re-encrypt with omit_key_data=True
    sink = _Sink()
    with new_encrypting_writer(kp, sink, omit_key_data=True) as w:  # type: ignore[arg-type]
        w.write(b"private")
    src = io.BytesIO(sink.getvalue())
    _, hdr = new_decrypting_reader(kp, src)

    assert not hdr.v1.key_data.HasField("key_name")
    assert not hdr.v1.key_data.HasField("mount_path")
    assert not hdr.v1.key_data.HasField("namespace")
    # EDK must still be present so decryption works
    assert hdr.v1.key_data.edk != b""


# ── error cases in decryption ─────────────────────────────────────────────────


def test_none_kp_in_decrypt_raises() -> None:
    with pytest.raises(EncryptionError, match="key provider was nil"):
        new_decrypting_reader(None, io.BytesIO(b""))


def test_none_src_in_decrypt_raises() -> None:
    kp = FakeKeyProvider()
    with pytest.raises(EncryptionError, match="reader was nil"):
        new_decrypting_reader(kp, None)


def test_wrong_magic_raises_invalid_magic_error() -> None:
    kp = FakeKeyProvider()
    bad_stream = io.BytesIO(b"\x00" * 20)
    with pytest.raises(InvalidMagicError):
        new_decrypting_reader(kp, bad_stream)


def test_wrong_aad_causes_decryption_failure() -> None:
    dek = os.urandom(32)
    kp = FakeKeyProvider(dek=dek)
    ct = _encrypt(b"secret", kp, aad=b"correct")
    src = io.BytesIO(ct)
    reader, _ = new_decrypting_reader(kp, src, aad=b"wrong")
    with pytest.raises(TinkError):
        reader.read()


def test_tampered_ciphertext_causes_decryption_failure() -> None:
    dek = os.urandom(32)
    kp = FakeKeyProvider(dek=dek)
    ct = bytearray(_encrypt(b"secret", kp))
    ct[-4] ^= 0xFF  # corrupt a byte near the authentication tag
    src = io.BytesIO(bytes(ct))
    reader, _ = new_decrypting_reader(kp, src)
    with pytest.raises(TinkError):
        reader.read()
