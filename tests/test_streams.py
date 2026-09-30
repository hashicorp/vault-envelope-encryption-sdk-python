# Copyright IBM Corp. 2025, 2026
# SPDX-License-Identifier: MPL-2.0

"""Acceptance tests for new_encrypting_stream and new_decrypting_stream.

These tests require a live Vault Enterprise server. They are gated by
``@pytest.mark.acceptance`` and are run in the python-acceptance CI job.

Mirror of Go test functions in envelope_encryption_test.go:
    TestNewEncryptingWriter
    TestNewDecryptingReader
    TestEncryptDecrypt (TransitKeyProvider and ScheduledKeyProvider)
    TestNewDecryptingReader_streamErrors (bad header, bad ciphertext)
"""

from __future__ import annotations

import datetime
import io
import struct

import pytest
from tink.core import TinkError

from tests.conftest import TEST_KEY_NAME, TEST_KEY_NAME_DERIVED
from vault_envelope._constants import MAGIC
from vault_envelope._scheduled_key_provider import ScheduledKeyProvider
from vault_envelope._streams import new_decrypting_stream, new_encrypting_stream
from vault_envelope._transit_key_provider import TransitKeyProvider
from vault_envelope.exceptions import HeaderParseError
from vault_envelope.key_provider import ProviderConfig


class _Sink(io.RawIOBase):
    """Write-only raw stream that keeps its buffer alive after tink calls close()."""

    def __init__(self, dest: io.BytesIO) -> None:
        self._dest = dest

    def write(self, b: bytes | bytearray | memoryview) -> int:  # type: ignore[override]
        n = self._dest.write(bytes(b))
        return n if n is not None else 0

    def writable(self) -> bool:
        return True

    def readable(self) -> bool:
        return False

    def close(self) -> None:
        pass


@pytest.mark.acceptance
def test_encrypt_decrypt_transit_key_provider(vault_client, transit_backend) -> None:  # noqa: ANN001
    """Full round-trip encryption and decryption with TransitKeyProvider and AAD."""
    provider = TransitKeyProvider(
        ProviderConfig(
            client=vault_client,
            key_name=TEST_KEY_NAME,
            backend=transit_backend,
            cache_size=1,
        )
    )

    plaintext = b"test plaintext with transit provider"
    aad = b"test aad"

    dest = io.BytesIO()
    with new_encrypting_stream(provider, dest, aad=aad) as writer:
        writer.write(plaintext)

    ciphertext = dest.getvalue()
    assert ciphertext.startswith(MAGIC)

    src = io.BytesIO(ciphertext)
    reader, header = new_decrypting_stream(provider, src, aad=aad)
    recovered = reader.read()

    assert recovered == plaintext
    assert header.v1.key_data.key_name == TEST_KEY_NAME
    assert header.v1.key_data.mount_path == transit_backend
    assert header.v1.key_data.edk != b""


@pytest.mark.acceptance
def test_encrypt_decrypt_scheduled_key_provider(vault_client, transit_backend) -> None:  # noqa: ANN001
    """Full round-trip encryption and decryption with ScheduledKeyProvider and AAD."""
    provider = ScheduledKeyProvider(
        ProviderConfig(
            client=vault_client,
            key_name=TEST_KEY_NAME_DERIVED,
            backend=transit_backend,
            days_past=1,
            days_future=1,
            daily_key_interval=datetime.timedelta(hours=24),
            cache_size=1,
            context=b"test-context",
        )
    )

    plaintext = b"test plaintext with scheduled provider"
    aad = b"scheduled aad"

    dest = io.BytesIO()
    with new_encrypting_stream(provider, dest, aad=aad) as writer:
        writer.write(plaintext)

    ciphertext = dest.getvalue()
    assert ciphertext.startswith(MAGIC)

    src = io.BytesIO(ciphertext)
    reader, header = new_decrypting_stream(provider, src, aad=aad)
    recovered = reader.read()

    assert recovered == plaintext
    assert header.v1.key_data.key_name == TEST_KEY_NAME_DERIVED
    assert header.v1.key_data.mount_path == transit_backend
    assert header.v1.key_data.edk != b""


@pytest.mark.acceptance
def test_decrypting_stream_with_length(vault_client, transit_backend) -> None:  # noqa: ANN001
    """length= kwarg limits reading from src correctly."""
    provider = TransitKeyProvider(
        ProviderConfig(
            client=vault_client,
            key_name=TEST_KEY_NAME,
            backend=transit_backend,
            cache_size=1,
        )
    )

    plaintext = b"test length provided"
    dest = io.BytesIO()
    with new_encrypting_stream(provider, dest) as writer:
        writer.write(plaintext)

    ciphertext = dest.getvalue()
    extra_trailing_bytes = b"TRAILING_GARBAGE_BYTES"
    src = io.BytesIO(ciphertext + extra_trailing_bytes)

    reader, header = new_decrypting_stream(provider, src, length=len(ciphertext))
    recovered = reader.read()

    assert recovered == plaintext


@pytest.mark.acceptance
def test_decrypting_stream_wrong_aad(vault_client, transit_backend) -> None:  # noqa: ANN001
    """Decryption with mismatched AAD raises TinkError."""
    provider = TransitKeyProvider(
        ProviderConfig(
            client=vault_client,
            key_name=TEST_KEY_NAME,
            backend=transit_backend,
            cache_size=1,
        )
    )

    plaintext = b"test aad mismatch"
    dest = io.BytesIO()
    with new_encrypting_stream(provider, dest, aad=b"correct-aad") as writer:
        writer.write(plaintext)

    src = io.BytesIO(dest.getvalue())
    reader, _ = new_decrypting_stream(provider, src, aad=b"wrong-aad")
    with pytest.raises(TinkError):
        reader.read()


@pytest.mark.acceptance
def test_decrypting_stream_empty_aad(vault_client, transit_backend) -> None:  # noqa: ANN001
    """Encrypt and decrypt with empty AAD succeeds."""
    provider = TransitKeyProvider(
        ProviderConfig(
            client=vault_client,
            key_name=TEST_KEY_NAME,
            backend=transit_backend,
            cache_size=1,
        )
    )

    plaintext = b"test empty aad"
    dest = io.BytesIO()
    with new_encrypting_stream(provider, dest, aad=b"") as writer:
        writer.write(plaintext)

    src = io.BytesIO(dest.getvalue())
    reader, _ = new_decrypting_stream(provider, src, aad=b"")
    assert reader.read() == plaintext


@pytest.mark.acceptance
def test_decrypting_stream_bad_header(vault_client, transit_backend) -> None:  # noqa: ANN001
    """Tampered header bytes cause HeaderParseError or DecryptionError."""
    provider = TransitKeyProvider(
        ProviderConfig(
            client=vault_client,
            key_name=TEST_KEY_NAME,
            backend=transit_backend,
            cache_size=1,
        )
    )

    plaintext = b"test bad header"
    dest = io.BytesIO()
    with new_encrypting_stream(provider, dest) as writer:
        writer.write(plaintext)

    raw = bytearray(dest.getvalue())
    magic_len = len(MAGIC)
    # Corrupt length prefix
    struct.pack_into("<I", raw, magic_len, 99999)

    src = io.BytesIO(bytes(raw))
    with pytest.raises(HeaderParseError):
        new_decrypting_stream(provider, src)


@pytest.mark.acceptance
def test_decrypting_stream_bad_ciphertext(vault_client, transit_backend) -> None:  # noqa: ANN001
    """Tampered ciphertext byte causes error during read()."""
    provider = TransitKeyProvider(
        ProviderConfig(
            client=vault_client,
            key_name=TEST_KEY_NAME,
            backend=transit_backend,
            cache_size=1,
        )
    )

    plaintext = b"test bad ciphertext"
    dest = io.BytesIO()
    with new_encrypting_stream(provider, dest) as writer:
        writer.write(plaintext)

    raw = bytearray(dest.getvalue())
    # Corrupt a byte near the end (ciphertext payload / tag)
    raw[-4] ^= 0xFF

    src = io.BytesIO(bytes(raw))
    reader, _ = new_decrypting_stream(provider, src)
    with pytest.raises(TinkError):
        reader.read()
