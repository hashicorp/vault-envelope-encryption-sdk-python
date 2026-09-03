# Copyright IBM Corp. 2025, 2026
# SPDX-License-Identifier: MPL-2.0

"""Tests for vault_envelope._crypto and vault_envelope._aad.

These tests verify the two low-level modules that form the cryptographic
foundation of the SDK — the Tink StreamingAead factory and the AAD builder.
No Vault, no key provider, no Tink internals exposed.

Test cases mirror the assertions in the Go repo's python_tink_verify/ scripts
so that regressions are caught both here (fast, pytest) and in the full
8-step verify job (end-to-end, CI).
"""

from __future__ import annotations

import io
import os

import pytest
from tink.core import TinkError

from vault_envelope._aad import build_aad
from vault_envelope._crypto import make_streaming_aead

# ── helpers ───────────────────────────────────────────────────────────────────


class _Sink(io.RawIOBase):
    """Write-only raw stream that keeps its buffer alive after tink close()."""

    def __init__(self) -> None:
        self._buf = io.BytesIO()

    def write(self, b: bytes | bytearray) -> int:  # type: ignore[override]
        return self._buf.write(b)

    def writable(self) -> bool:
        return True

    def readable(self) -> bool:
        return False

    def close(self) -> None:
        pass  # do not close underlying BytesIO

    def getvalue(self) -> bytes:
        return self._buf.getvalue()


def _roundtrip(dek: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """Encrypt then decrypt *plaintext* with *dek*; return recovered plaintext."""
    sa = make_streaming_aead(dek)

    # Encrypt
    sink = _Sink()
    enc = sa.new_encrypting_stream(io.BufferedWriter(sink), aad)  # type: ignore[arg-type]
    enc.write(plaintext)
    enc.close()
    ciphertext = sink.getvalue()

    # Decrypt
    dec = sa.new_decrypting_stream(io.BufferedReader(io.BytesIO(ciphertext)), aad)
    return dec.read()


# ── make_streaming_aead ───────────────────────────────────────────────────────


def test_make_streaming_aead_32_byte_dek_returns_without_error() -> None:
    """make_streaming_aead(32-byte dek) → returns without error."""
    dek = os.urandom(32)
    sa = make_streaming_aead(dek)
    assert sa is not None
    assert hasattr(sa, "new_encrypting_stream")
    assert hasattr(sa, "new_decrypting_stream")


def test_make_streaming_aead_aes256_round_trip() -> None:
    """AES-256 round-trip: encrypt then decrypt → original plaintext."""
    dek = os.urandom(32)
    plaintext = b"vault envelope encryption - AES-256 round-trip"
    result = _roundtrip(dek, plaintext, aad=b"test-aad")
    assert result == plaintext


def test_make_streaming_aead_aes128_round_trip() -> None:
    """AES-128 (16-byte DEK) round-trip."""
    dek = os.urandom(16)
    plaintext = b"vault envelope encryption - AES-128 round-trip"
    result = _roundtrip(dek, plaintext)
    assert result == plaintext


def test_make_streaming_aead_invalid_dek_raises_value_error() -> None:
    """15-byte DEK → raises ValueError."""
    with pytest.raises(ValueError, match="invalid DEK length"):
        make_streaming_aead(os.urandom(15))


def test_make_streaming_aead_64_byte_dek_raises_value_error() -> None:
    """64-byte DEK → raises ValueError (Go only accepts 16 or 32 bytes)."""
    with pytest.raises(ValueError, match="invalid DEK length"):
        make_streaming_aead(os.urandom(64))


def test_make_streaming_aead_tink_inner_header_byte_aes256() -> None:
    """AES-256 ciphertext first byte == 40 (Tink inner header: 1 + 32 + 7)."""
    dek = os.urandom(32)
    sa = make_streaming_aead(dek)
    sink = _Sink()
    enc = sa.new_encrypting_stream(io.BufferedWriter(sink), b"aad")  # type: ignore[arg-type]
    enc.write(b"x")
    enc.close()
    assert sink.getvalue()[0] == 40


def test_make_streaming_aead_tink_inner_header_byte_aes128() -> None:
    """AES-128 ciphertext first byte == 24 (Tink inner header: 1 + 16 + 7)."""
    dek = os.urandom(16)
    sa = make_streaming_aead(dek)
    sink = _Sink()
    enc = sa.new_encrypting_stream(io.BufferedWriter(sink), b"aad")  # type: ignore[arg-type]
    enc.write(b"x")
    enc.close()
    assert sink.getvalue()[0] == 24


def test_make_streaming_aead_wrong_aad_rejected() -> None:
    """Wrong AAD on decrypt raises TinkError (integrity protection)."""
    dek = os.urandom(32)
    sa = make_streaming_aead(dek)
    sink = _Sink()
    enc = sa.new_encrypting_stream(io.BufferedWriter(sink), b"correct-aad")  # type: ignore[arg-type]
    enc.write(b"secret")
    enc.close()
    with pytest.raises(TinkError):
        dec = sa.new_decrypting_stream(
            io.BufferedReader(io.BytesIO(sink.getvalue())), b"wrong-aad"
        )
        dec.read()


# ── build_aad ─────────────────────────────────────────────────────────────────


def test_build_aad_empty_caller_aad_equals_preamble() -> None:
    """build_aad(preamble, b"") == preamble."""
    preamble = b"MAGIC\x01\x00\x00\x00header"
    assert build_aad(preamble, b"") == preamble


def test_build_aad_with_caller_aad_concatenates() -> None:
    """build_aad(preamble, b"extra") == preamble + b"extra"."""
    preamble = b"MAGIC\x01\x00\x00\x00header"
    extra = b"extra"
    result = build_aad(preamble, extra)
    assert result == preamble + extra
    assert result[: len(preamble)] == preamble
    assert result[len(preamble) :] == extra


def test_build_aad_does_not_mutate_inputs() -> None:
    """build_aad must not modify preamble or caller_aad."""
    preamble = bytearray(b"preamble")
    caller_aad = bytearray(b"extra")
    preamble_copy = bytes(preamble)
    caller_copy = bytes(caller_aad)
    build_aad(bytes(preamble), bytes(caller_aad))
    assert bytes(preamble) == preamble_copy
    assert bytes(caller_aad) == caller_copy
