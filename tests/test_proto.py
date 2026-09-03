# Copyright IBM Corp. 2025, 2026
# SPDX-License-Identifier: MPL-2.0

"""Tests for generated protobuf stubs — round-trip marshal/unmarshal of Header."""

from google.protobuf import message as pb_message
from google.protobuf import timestamp_pb2

from vault_envelope._proto.envelope_encryption_pb2 import (
    AlgorithmParameters,
    Header,
    KeyData,
)


def _build_header(key_name: str = "my-key", mount_path: str = "transit") -> Header:
    """Helper: build a fully-populated Header proto."""
    h = Header()
    h.version = 1
    v1 = h.v1
    v1.algorithm = "OAE2-AES256-GCM96-HKDF"
    v1.mime_type = "application/octet-stream"
    v1.encoding = "none"
    v1.created.CopyFrom(timestamp_pb2.Timestamp(seconds=1_700_000_000, nanos=0))
    v1.key_data.CopyFrom(
        KeyData(
            namespace="ns1",
            mount_path=mount_path,
            key_name=key_name,
            key_version=2,
            edk=b"\xde\xad\xbe\xef",
        )
    )
    return h


def test_header_round_trip_marshal_unmarshal() -> None:
    original = _build_header()
    wire = original.SerializeToString()
    restored = Header()
    restored.ParseFromString(wire)

    assert restored.version == 1
    assert restored.v1.algorithm == "OAE2-AES256-GCM96-HKDF"
    assert restored.v1.key_data.key_name == "my-key"
    assert restored.v1.key_data.mount_path == "transit"
    assert restored.v1.key_data.key_version == 2
    assert restored.v1.key_data.edk == b"\xde\xad\xbe\xef"
    assert restored.v1.key_data.namespace == "ns1"


def test_header_key_data_edk_bytes() -> None:
    h = _build_header()
    assert h.v1.key_data.edk == b"\xde\xad\xbe\xef"


def test_algo_params_round_trip() -> None:
    h = Header()
    h.version = 1
    h.v1.algorithm = "OAE2-AES256-GCM96-HKDF"
    h.v1.algo_params.CopyFrom(
        AlgorithmParameters(hkdfAlgo="SHA256", ciphertextSegmentSize=1_024_768)
    )
    wire = h.SerializeToString()

    restored = Header()
    restored.ParseFromString(wire)
    assert restored.v1.algo_params.hkdfAlgo == "SHA256"
    assert restored.v1.algo_params.ciphertextSegmentSize == 1_024_768


def test_empty_header_is_valid_proto() -> None:
    h = Header()
    wire = h.SerializeToString()
    restored = Header()
    restored.ParseFromString(wire)
    assert restored.version == 0  # default proto3 int value


def test_invalid_bytes_raise_decode_error() -> None:
    import pytest

    h = Header()
    with pytest.raises(pb_message.DecodeError):
        h.ParseFromString(b"\xff\xff\xff\xff")


def test_salt_and_nonce_prefix_are_empty_in_new_header() -> None:
    """HeaderV1.salt and nonce_prefix must be empty bytes in a freshly built header.

    The proto schema defines these fields (bytes salt = 7; bytes nonce_prefix = 8)
    but neither the Go SDK nor this SDK writes them today. If the Go SDK ever starts
    populating them to seed Tink's HKDF, Python must handle them too — this test
    acts as a canary: it fails the moment our SDK starts writing non-empty values,
    forcing an explicit review.
    """
    from vault_envelope.header import new_header

    h = new_header()
    assert h.v1.salt == b"", f"expected empty salt, got {h.v1.salt!r}"
    assert h.v1.nonce_prefix == b"", (
        f"expected empty nonce_prefix, got {h.v1.nonce_prefix!r}"
    )
