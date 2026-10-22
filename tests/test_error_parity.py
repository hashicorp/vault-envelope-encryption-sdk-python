# Copyright IBM Corp. 2026
# SPDX-License-Identifier: MPL-2.0

"""Error-message parity tests — Python SDK error strings vs Go SDK.

Every user-visible exception message in the Python SDK is asserted here so
future refactors cannot silently change strings that callers or log-parsers
may depend on.  Each test cites the corresponding Go source location.

These are pure unit tests — no Vault server or ``go`` binary required.

Go source: envelope_encryption.go, key_provider.go, transit_key_provider.go,
           scheduled_key_provider.go
"""

from __future__ import annotations

import io
import struct

import pytest

from vault_envelope._proto.envelope_encryption_pb2 import KeyData
from vault_envelope._streams import new_decrypting_stream, new_encrypting_stream
from vault_envelope.exceptions import (
    DecryptionError,
    EncryptionError,
    HeaderParseError,
    InvalidMagicError,
    KeyProviderError,
)
from vault_envelope.header import read_header
from vault_envelope.key_provider import (
    KeyPair,
    KeyProvider,
    ProviderConfig,
    _check_common_config,
    _parse_edk_ciphertext,
    _to_transit_ciphertext,
)

# ── Shared test doubles ───────────────────────────────────────────────────────


class _OkProvider(KeyProvider):
    """Minimal working provider used by tests that only need a valid provider."""

    _DEK = b"\x01" * 32
    _EDK = b"\x02" * 4

    def get_key_pair(self) -> KeyPair:
        return KeyPair(key_version=1, edk=self._EDK, dek=self._DEK)

    def decrypt_data_key(self, edk: str) -> bytes:
        return self._DEK

    def get_key_data(self) -> KeyData:
        return KeyData(mount_path="transit", key_name="key", key_version=1)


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


def _make_blob(plaintext: bytes = b"parity") -> bytes:
    """Produce a valid ciphertext blob using _OkProvider."""
    kp = _OkProvider()
    sink = _Sink()
    with new_encrypting_stream(kp, sink) as w:  # type: ignore[arg-type]
        w.write(plaintext)
    return sink.getvalue()


# ── new_encrypting_stream error strings ───────────────────────────────────────
# Go: envelope_encryption.go — NewEncryptingWriter


def test_encrypt_nil_provider() -> None:
    """Go: ``fmt.Errorf("key provider was nil")``."""
    with pytest.raises(EncryptionError, match="key provider was nil"):
        new_encrypting_stream(None, io.BytesIO())


def test_encrypt_nil_dest() -> None:
    """Go: ``fmt.Errorf("writer was nil")``."""
    with pytest.raises(EncryptionError, match="writer was nil"):
        new_encrypting_stream(_OkProvider(), None)


def test_encrypt_get_key_pair_error() -> None:
    """Go: ``fmt.Errorf("error getting key pair: %v", err)``."""

    class _BrokenPair(KeyProvider):
        def get_key_pair(self) -> KeyPair:
            raise RuntimeError("vault unreachable")

        def decrypt_data_key(self, edk: str) -> bytes:
            return b""

        def get_key_data(self) -> KeyData:
            return KeyData()

    with pytest.raises(EncryptionError, match="error getting key pair"):
        new_encrypting_stream(_BrokenPair(), io.BytesIO())


def test_encrypt_bad_dek_creates_aead_error() -> None:
    """Go: ``fmt.Errorf("error creating aead: %v", err)`` (encrypt side).

    A 7-byte DEK is rejected by the Tink AEAD factory.
    """

    class _BadDEK(KeyProvider):
        def get_key_pair(self) -> KeyPair:
            return KeyPair(key_version=1, edk=b"\x00", dek=b"\x00" * 7)

        def decrypt_data_key(self, edk: str) -> bytes:
            return b"\x00" * 7

        def get_key_data(self) -> KeyData:
            return KeyData()

    with pytest.raises(EncryptionError, match="error creating aead"):
        new_encrypting_stream(_BadDEK(), io.BytesIO())


def test_encrypt_write_preamble_error() -> None:
    """Go: ``fmt.Errorf("error commiting header: %v", err)``.

    Python intentionally corrects the typo → ``"error committing header"``.
    """

    class _BrokenDest(io.RawIOBase):
        def write(self, b: bytes | bytearray) -> int:  # type: ignore[override]
            raise OSError("disk full")

        def writable(self) -> bool:
            return True

    with pytest.raises(EncryptionError, match="error committing header"):
        new_encrypting_stream(_OkProvider(), _BrokenDest())


# ── new_decrypting_stream error strings ───────────────────────────────────────
# Go: envelope_encryption.go — NewDecryptingReader


def test_decrypt_nil_provider() -> None:
    """Go: ``fmt.Errorf("key provider was nil")``."""
    with pytest.raises(EncryptionError, match="key provider was nil"):
        new_decrypting_stream(None, io.BytesIO())


def test_decrypt_nil_src() -> None:
    """Go: ``fmt.Errorf("reader was nil")``."""
    with pytest.raises(EncryptionError, match="reader was nil"):
        new_decrypting_stream(_OkProvider(), None)


def test_decrypt_stream_too_short() -> None:
    """Go: error from ``io.ReadFull(in, magicBytes)`` → propagated as InvalidMagicError."""
    with pytest.raises(InvalidMagicError, match="stream too short"):
        new_decrypting_stream(_OkProvider(), io.BytesIO(b"\x00\x01"))


def test_decrypt_invalid_magic() -> None:
    """Go: ``fmt.Errorf("invalid envelope encryption magic value")``."""
    with pytest.raises(
        InvalidMagicError, match="invalid envelope encryption magic value"
    ):
        new_decrypting_stream(_OkProvider(), io.BytesIO(b"\x00" * 20))


def test_decrypt_truncated_header() -> None:
    """Go: ``fmt.Errorf("error reading header: %v", err)`` (not enough bytes)."""
    from vault_envelope._constants import MAGIC

    length_prefix = struct.pack("<I", 9999)
    short_stream = io.BytesIO(MAGIC + length_prefix + b"\x01\x02")
    with pytest.raises(HeaderParseError, match="expected 9999"):
        new_decrypting_stream(_OkProvider(), short_stream)


def test_decrypt_corrupted_header_proto() -> None:
    """Go: ``fmt.Errorf("error unmarshalling header: %v", err)``."""
    from vault_envelope._constants import MAGIC

    # Write syntactically valid magic + length, then garbage proto bytes.
    garbage_proto = b"\xff\xff\xff\xff\xff"
    length_prefix = struct.pack("<I", len(garbage_proto))
    stream = io.BytesIO(MAGIC + length_prefix + garbage_proto + b"\x00" * 100)
    with pytest.raises(HeaderParseError, match="error unmarshalling header"):
        new_decrypting_stream(_OkProvider(), stream)


def test_decrypt_decrypt_data_key_error() -> None:
    """Go: ``fmt.Errorf("error decrypting key: %v", err)``."""

    class _FailDecrypt(KeyProvider):
        def get_key_pair(self) -> KeyPair:
            return _OkProvider().get_key_pair()

        def decrypt_data_key(self, edk: str) -> bytes:
            raise RuntimeError("key gone")

        def get_key_data(self) -> KeyData:
            return _OkProvider().get_key_data()

    blob = _make_blob()
    with pytest.raises(DecryptionError, match="error decrypting key"):
        new_decrypting_stream(_FailDecrypt(), io.BytesIO(blob))


def test_decrypt_bad_dek_creates_aead_error() -> None:
    """Go: ``fmt.Errorf("error creating aead: %v", err)`` (decrypt side)."""

    class _BadDEKDecrypt(KeyProvider):
        def get_key_pair(self) -> KeyPair:
            return _OkProvider().get_key_pair()

        def decrypt_data_key(self, edk: str) -> bytes:
            return b"\x00" * 7  # invalid DEK length

        def get_key_data(self) -> KeyData:
            return _OkProvider().get_key_data()

    blob = _make_blob()
    with pytest.raises(DecryptionError, match="error creating aead"):
        new_decrypting_stream(_BadDEKDecrypt(), io.BytesIO(blob))


# ── read_header error strings ─────────────────────────────────────────────────
# Go: envelope_encryption.go — ReadHeader / readHeaderOnly


def test_read_header_bad_magic() -> None:
    """Go: ``fmt.Errorf("invalid envelope encryption magic value")``."""
    with pytest.raises(
        InvalidMagicError, match="invalid envelope encryption magic value"
    ):
        read_header(io.BytesIO(b"\x00" * 20))


def test_read_header_corrupted_proto() -> None:
    """Go: ``fmt.Errorf("error unmarshalling header: %v", err)``."""
    from vault_envelope._constants import MAGIC

    garbage = b"\xff\xff\xff\xff\xff"
    prefix = struct.pack("<I", len(garbage))
    with pytest.raises(HeaderParseError, match="error unmarshalling header"):
        read_header(io.BytesIO(MAGIC + prefix + garbage))


# ── _check_common_config error strings ────────────────────────────────────────
# Go: key_provider.go — checkCommonConfig


def test_config_missing_client() -> None:
    """Go: ``"missing client"``."""
    with pytest.raises(ValueError, match="missing client"):
        _check_common_config(ProviderConfig())


def test_config_negative_cache_size() -> None:
    """Go: ``"cache size must not be negative"``."""

    class _FakeClient:
        pass

    with pytest.raises(ValueError, match="cache size must not be negative"):
        _check_common_config(ProviderConfig(client=_FakeClient(), cache_size=-1))


def test_config_missing_backend() -> None:
    """Go: ``"missing backend"``."""

    class _FakeClient:
        pass

    with pytest.raises(ValueError, match="missing backend"):
        _check_common_config(ProviderConfig(client=_FakeClient(), backend=""))


def test_config_missing_key_name() -> None:
    """Go: ``"missing key name"``."""

    class _FakeClient:
        pass

    with pytest.raises(ValueError, match="missing key name"):
        _check_common_config(ProviderConfig(client=_FakeClient(), backend="transit"))


def test_config_invalid_key_bits() -> None:
    """Go: ``"invalid key size: must be 128, 256, or 512"``."""

    class _FakeClient:
        pass

    with pytest.raises(ValueError, match="invalid key size: must be 128, 256, or 512"):
        _check_common_config(
            ProviderConfig(
                client=_FakeClient(),
                backend="transit",
                key_name="key",
                key_bits=24,
            )
        )


# ── _to_transit_ciphertext error strings ──────────────────────────────────────
# Go: key_provider.go — toTransitCiphertext / parseEDKCiphertext


def test_to_transit_ciphertext_negative_version() -> None:
    """Go: ``"invalid version: %d"`` → Python: ``"invalid version: -1"``."""
    with pytest.raises(KeyProviderError, match="invalid version"):
        _to_transit_ciphertext(-1, b"\x01\x02\x03")


def test_to_transit_ciphertext_blank_ciphertext() -> None:
    """Go: ``"ciphertext cannot be blank"``."""
    with pytest.raises(KeyProviderError, match="ciphertext cannot be blank"):
        _to_transit_ciphertext(1, b"")


# ── _parse_edk_ciphertext error strings ───────────────────────────────────────
# Go: ``"invalid edk"`` (Python: more descriptive variants for debuggability)


def test_parse_edk_invalid_format() -> None:
    """Python: ``"invalid edk format: ..."``  (Go: ``"invalid edk"``).

    Python includes the offending value to aid debugging — intentional improvement.
    """
    with pytest.raises(KeyProviderError, match="invalid edk format"):
        _parse_edk_ciphertext("notvalid")


def test_parse_edk_bad_version_segment() -> None:
    """Python: ``"invalid edk version segment: ..."`` — missing leading 'v'."""
    with pytest.raises(KeyProviderError, match="invalid edk version segment"):
        _parse_edk_ciphertext("vault:123:abc")


def test_parse_edk_failed_to_parse_version() -> None:
    """Go: ``"failed to parse version from EDK: %v"``."""
    with pytest.raises(KeyProviderError, match="failed to parse version from EDK"):
        _parse_edk_ciphertext("vault:vabc:dGVzdA==")


def test_parse_edk_bad_base64() -> None:
    """Go: ``"error decoding ciphertext: %v"``."""
    with pytest.raises(KeyProviderError, match="error decoding ciphertext"):
        _parse_edk_ciphertext("vault:v1:!!!not-base64!!!")
