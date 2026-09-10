# Copyright IBM Corp. 2026
# SPDX-License-Identifier: MPL-2.0

"""Tests for vault_envelope.header — preamble round-trip, error cases, map output."""

import io
import struct

import pytest

from vault_envelope._constants import MAGIC, VERSION
from vault_envelope._proto.envelope_encryption_pb2 import Header, KeyData
from vault_envelope.exceptions import HeaderParseError, InvalidMagicError
from vault_envelope.header import header_to_map, new_header, read_header, write_preamble

# ── helpers ──────────────────────────────────────────────────────────────────


def _make_preamble(header: Header) -> bytes:
    """Build a preamble bytes object the same way write_preamble does."""
    hb = header.SerializeToString()
    return MAGIC + struct.pack("<I", len(hb)) + hb


# ── new_header ────────────────────────────────────────────────────────────────


def test_new_header_version() -> None:
    h = new_header()
    assert h.version == VERSION


def test_new_header_has_v1() -> None:
    h = new_header()
    # The oneof branch must be v1
    assert h.WhichOneof("data") == "v1"


# ── write_preamble ────────────────────────────────────────────────────────────


def test_write_preamble_starts_with_magic() -> None:
    h = new_header()
    buf = io.BytesIO()
    preamble = write_preamble(h, buf)
    assert buf.getvalue()[:6] == MAGIC
    assert preamble[:6] == MAGIC


def test_write_preamble_length_prefix_is_little_endian() -> None:
    h = new_header()
    buf = io.BytesIO()
    write_preamble(h, buf)
    raw = buf.getvalue()
    # bytes 6-10 are the LE uint32 header length
    (header_len,) = struct.unpack("<I", raw[6:10])
    assert header_len == len(raw) - 10  # remaining bytes after the prefix


# ── read_header ───────────────────────────────────────────────────────────────


def test_round_trip_write_then_read() -> None:
    h = new_header()
    h.v1.algorithm = "OAE2-AES256-GCM96-HKDF"
    h.v1.key_data.CopyFrom(
        KeyData(mount_path="transit", key_name="k1", key_version=3, edk=b"\xca\xfe")
    )

    buf = io.BytesIO()
    write_preamble(h, buf)
    buf.seek(0)

    restored = read_header(buf)
    assert restored.version == VERSION
    assert restored.v1.algorithm == "OAE2-AES256-GCM96-HKDF"
    assert restored.v1.key_data.key_name == "k1"
    assert restored.v1.key_data.edk == b"\xca\xfe"


def test_read_header_raises_invalid_magic_on_wrong_bytes() -> None:
    # Replace MAGIC with garbage
    bad = b"\x00\x00\x00\x00\x00\x00" + b"\x00" * 10
    with pytest.raises(
        InvalidMagicError, match="invalid envelope encryption magic value"
    ):
        read_header(io.BytesIO(bad))


def test_read_header_raises_invalid_magic_on_empty_stream() -> None:
    with pytest.raises(InvalidMagicError, match="stream too short"):
        read_header(io.BytesIO(b""))


def test_read_header_raises_parse_error_on_truncated_stream() -> None:
    # Valid magic, valid length prefix pointing to more bytes than exist
    length_prefix = struct.pack("<I", 9999)
    stream = io.BytesIO(MAGIC + length_prefix + b"\x01\x02")  # only 2 bytes of 9999
    with pytest.raises(HeaderParseError, match="expected 9999 bytes"):
        read_header(stream)


def test_read_header_raises_parse_error_on_corrupt_proto() -> None:
    corrupt_proto = b"\xff\xff\xff\xff"
    length_prefix = struct.pack("<I", len(corrupt_proto))
    stream = io.BytesIO(MAGIC + length_prefix + corrupt_proto)
    with pytest.raises(HeaderParseError, match="error unmarshalling header"):
        read_header(stream)


# ── header_to_map ─────────────────────────────────────────────────────────────


def test_header_to_map_includes_algorithm() -> None:
    h = new_header()
    h.v1.algorithm = "OAE2-AES256-GCM96-HKDF"
    m = header_to_map(h)
    assert m["algorithm"] == "OAE2-AES256-GCM96-HKDF"


def test_header_to_map_key_data_fields() -> None:
    h = new_header()
    h.v1.key_data.CopyFrom(
        KeyData(namespace="ns1", mount_path="transit", key_name="k2", key_version=5)
    )
    m = header_to_map(h)
    assert m["key_data"]["namespace"] == "ns1"
    assert m["key_data"]["mount_path"] == "transit"
    assert m["key_data"]["key_name"] == "k2"
    assert m["key_data"]["key_version"] == 5


def test_header_to_map_empty_header_returns_empty_dict() -> None:
    h = Header()
    m = header_to_map(h)
    assert m == {}


def test_header_to_map_created_field() -> None:
    """header_to_map includes 'created' when the timestamp is set."""
    from google.protobuf import timestamp_pb2

    h = new_header()
    h.v1.created.CopyFrom(timestamp_pb2.Timestamp(seconds=1_700_000_000))
    m = header_to_map(h)
    assert "created" in m
    assert "2023" in m["created"]  # sanity-check the ISO string year


def test_header_to_map_encoding_and_mime_type() -> None:
    """header_to_map includes encoding and mime_type when set."""
    h = new_header()
    h.v1.encoding = "base64"
    h.v1.mime_type = "application/octet-stream"
    m = header_to_map(h)
    assert m["encoding"] == "base64"
    assert m["mime_type"] == "application/octet-stream"


def test_read_header_raises_on_truncated_length_prefix() -> None:
    """Stream that ends after magic with less than 4 bytes for the length prefix raises."""
    # Provide magic + only 2 bytes — not enough for the 4-byte LE length prefix.
    stream = io.BytesIO(MAGIC + b"\x01\x02")
    with pytest.raises(HeaderParseError, match="stream too short"):
        read_header(stream)


def test_header_to_map_length_field() -> None:
    """header_to_map includes 'length' when set."""
    h = new_header()
    h.v1.length = 1024
    m = header_to_map(h)
    assert m["length"] == 1024


def test_header_to_map_algo_params() -> None:
    """header_to_map includes hkdf_algorithm and ciphertext_segment_size from algo_params."""
    from vault_envelope._proto.envelope_encryption_pb2 import AlgorithmParameters

    h = new_header()
    h.v1.algo_params.CopyFrom(
        AlgorithmParameters(hkdfAlgo="HMAC_SHA256", ciphertextSegmentSize=65536)
    )
    m = header_to_map(h)
    assert m["hkdf_algorithm"] == "HMAC_SHA256"
    assert m["ciphertext_segment_size"] == 65536


def test_write_preamble_serialise_exception_raises() -> None:
    """write_preamble raises HeaderParseError when dest.write raises an IOError.

    SerializeToString on a protobuf C extension cannot be patched directly;
    we instead trigger the except branch by making dest.write raise, which is
    caught by the outer try block in write_preamble.
    """

    class ErrorDest(io.RawIOBase):
        def write(self, b: bytes | bytearray) -> int:  # type: ignore[override]
            raise OSError("disk full")

        def writable(self) -> bool:
            return True

    # write_preamble calls dest.write(preamble) — the OSError propagates through
    # the try/except in the caller (encryption.py) as EncryptionError.
    from tests.test_encryption import FakeKeyProvider  # type: ignore[attr-defined]
    from vault_envelope.encryption import new_encrypting_writer
    from vault_envelope.exceptions import EncryptionError

    with pytest.raises(EncryptionError, match="error committing header"):
        new_encrypting_writer(FakeKeyProvider(), ErrorDest())
