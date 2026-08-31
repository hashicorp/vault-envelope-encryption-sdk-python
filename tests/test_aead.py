# Copyright IBM Corp. 2025, 2026
# SPDX-License-Identifier: MPL-2.0

"""Tests for vault_envelope._aead — AEAD setup and encrypt/decrypt round-trip."""

import io
import os

import pytest
from tink.core import TinkError

from vault_envelope._aead import setup_aead
from vault_envelope._proto.envelope_encryption_pb2 import AlgorithmParameters
from vault_envelope.exceptions import EncryptionError
from vault_envelope.header import new_header

# ── helpers ──────────────────────────────────────────────────────────────────


class _Sink(io.RawIOBase):
    """Write-only raw stream that keeps its buffer alive after close()."""

    def __init__(self) -> None:
        self._buf = io.BytesIO()

    def write(self, b: bytes | bytearray) -> int:  # type: ignore[override]
        return self._buf.write(b)

    def writable(self) -> bool:
        return True

    def readable(self) -> bool:
        return False

    def close(self) -> None:
        pass  # do not close the underlying BytesIO

    def getvalue(self) -> bytes:
        return self._buf.getvalue()


def _encrypt_bytes(plaintext: bytes, dek: bytes, aad: bytes = b"") -> bytes:
    """Encrypt using the AEAD primitive built from a fresh default header."""
    header = new_header()
    sa = setup_aead(header, dek)
    sink = _Sink()
    w = sa.new_encrypting_stream(io.BufferedWriter(sink), aad)  # type: ignore[arg-type]
    w.write(plaintext)
    w.close()
    return sink.getvalue()


def _decrypt_bytes(ciphertext: bytes, dek: bytes, aad: bytes = b"") -> bytes:
    header = new_header()
    sa = setup_aead(header, dek)
    src = io.BufferedReader(io.BytesIO(ciphertext))
    r = sa.new_decrypting_stream(src, aad)
    return r.read()


# ── setup_aead ────────────────────────────────────────────────────────────────


def test_setup_aead_returns_primitive_for_32_byte_dek() -> None:

    dek = os.urandom(32)
    header = new_header()
    sa = setup_aead(header, dek)
    assert hasattr(sa, "new_encrypting_stream")
    assert hasattr(sa, "new_decrypting_stream")


def test_setup_aead_returns_primitive_for_16_byte_dek() -> None:
    dek = os.urandom(16)
    header = new_header()
    sa = setup_aead(header, dek)
    assert sa is not None


def test_setup_aead_raises_for_invalid_dek_length() -> None:
    header = new_header()
    with pytest.raises(EncryptionError, match="invalid DEK length"):
        setup_aead(header, b"tooshort")


def test_setup_aead_uses_defaults_when_no_algo_params() -> None:
    """Header without algo_params falls back to DEFAULT_HKDF_ALGO + DEFAULT_CIPHERTEXT_SEGMENT_SIZE."""
    header = new_header()
    # new_header() creates a HeaderV1 with no algo_params set — this hits the else branch.
    assert not header.v1.HasField("algo_params")
    dek = os.urandom(32)
    sa = setup_aead(header, dek)
    assert sa is not None
    # Confirm the primitive works — round-trip proves defaults are valid.
    sink = _Sink()
    enc = sa.new_encrypting_stream(io.BufferedWriter(sink), b"aad")  # type: ignore[arg-type]
    enc.write(b"default params test")
    enc.close()
    dec = sa.new_decrypting_stream(
        io.BufferedReader(io.BytesIO(sink.getvalue())), b"aad"
    )
    assert dec.read() == b"default params test"


def test_setup_aead_uses_algo_params_from_header() -> None:
    header = new_header()
    header.v1.algo_params.CopyFrom(
        AlgorithmParameters(hkdfAlgo="SHA256", ciphertextSegmentSize=1_024_768)
    )
    dek = os.urandom(32)
    sa = setup_aead(header, dek)
    assert sa is not None


def test_setup_aead_raises_for_unknown_hkdf_algo() -> None:
    header = new_header()
    header.v1.algo_params.CopyFrom(
        AlgorithmParameters(hkdfAlgo="MD5", ciphertextSegmentSize=1_024_768)
    )
    with pytest.raises(EncryptionError, match="unsupported HKDF algorithm"):
        setup_aead(header, os.urandom(32))


# ── encrypt/decrypt round-trip ────────────────────────────────────────────────


def test_round_trip_aes256() -> None:
    dek = os.urandom(32)
    plaintext = b"hello vault envelope encryption"
    ct = _encrypt_bytes(plaintext, dek, aad=b"test-aad")
    result = _decrypt_bytes(ct, dek, aad=b"test-aad")
    assert result == plaintext


def test_round_trip_aes128() -> None:
    dek = os.urandom(16)
    plaintext = b"short message"
    ct = _encrypt_bytes(plaintext, dek)
    result = _decrypt_bytes(ct, dek)
    assert result == plaintext


def test_wrong_aad_fails_decryption() -> None:
    dek = os.urandom(32)
    ct = _encrypt_bytes(b"secret", dek, aad=b"correct-aad")
    with pytest.raises(TinkError):
        _decrypt_bytes(ct, dek, aad=b"wrong-aad")


def test_wrong_dek_fails_decryption() -> None:
    dek1 = os.urandom(32)
    dek2 = os.urandom(32)
    ct = _encrypt_bytes(b"secret", dek1)
    with pytest.raises(TinkError):
        _decrypt_bytes(ct, dek2)


def test_tampered_ciphertext_fails_decryption() -> None:
    dek = os.urandom(32)
    ct = bytearray(_encrypt_bytes(b"secret", dek))
    ct[-4] ^= 0xFF  # flip a byte near the end
    with pytest.raises(TinkError):
        _decrypt_bytes(bytes(ct), dek)
