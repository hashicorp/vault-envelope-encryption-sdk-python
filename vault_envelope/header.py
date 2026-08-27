# Copyright IBM Corp. 2025, 2026
# SPDX-License-Identifier: MPL-2.0

"""Preamble read/write and header introspection.

Wire layout (byte-identical to the Go SDK):
    [6 bytes MAGIC][4 bytes LE-uint32 header-length][N bytes proto-marshalled Header]

This preamble is also prepended to any caller-supplied AAD before being handed
to tink — see encryption.py.
"""

from __future__ import annotations

import logging
import struct
from typing import Any, BinaryIO

from google.protobuf import message as pb_message

from vault_envelope._constants import MAGIC, VERSION
from vault_envelope._proto.envelope_encryption_pb2 import Header, HeaderV1, KeyData
from vault_envelope.exceptions import HeaderParseError, InvalidMagicError

logger = logging.getLogger(__name__)


def new_header() -> Header:
    """Return a fresh Header at VERSION=1 with an empty HeaderV1 and KeyData.

    Mirrors Go's NewHeader().
    """
    h = Header()
    h.version = VERSION
    # Accessing h.v1 implicitly creates the oneof branch.
    _ = h.v1
    h.v1.key_data.CopyFrom(KeyData())
    return h


def write_preamble(header: Header, dest: BinaryIO) -> bytes:
    """Serialise *header*, write MAGIC + LE-uint32(len) + proto_bytes to *dest*.

    Returns the raw preamble bytes — the caller must include these at the start
    of the tink AAD (Go: ``aad := append(buffer.Bytes(), opts.aad...)``).

    Raises HeaderParseError if the header cannot be serialised.
    """
    try:
        header_bytes = header.SerializeToString()
    except Exception as exc:
        raise HeaderParseError(f"error marshalling header: {exc}") from exc

    length_prefix = struct.pack(
        "<I", len(header_bytes)
    )  # Go: binary.LittleEndian.PutUint32
    preamble = MAGIC + length_prefix + header_bytes

    dest.write(preamble)
    logger.debug("wrote preamble: magic=%r header_len=%d", MAGIC, len(header_bytes))
    return preamble


def read_header(src: BinaryIO) -> Header:
    """Read and validate the preamble from *src*, return the parsed Header.

    Raises:
        InvalidMagicError: if the first 6 bytes are not MAGIC.
        HeaderParseError:  if the stream is truncated or the proto is invalid.

    Mirrors Go's ReadHeader + readHeaderOnly.
    """
    magic_buf = src.read(len(MAGIC))
    if len(magic_buf) < len(MAGIC):
        raise InvalidMagicError("error reading magic value: stream too short")
    if magic_buf != MAGIC:
        raise InvalidMagicError("invalid envelope encryption magic value")

    len_buf = src.read(4)
    if len(len_buf) < 4:
        raise HeaderParseError("error reading header length: stream too short")
    (header_length,) = struct.unpack("<I", len_buf)

    header_bytes = src.read(header_length)
    if len(header_bytes) < header_length:
        raise HeaderParseError(
            f"error reading header: expected {header_length} bytes, got {len(header_bytes)}"
        )

    header = Header()
    try:
        header.ParseFromString(header_bytes)
    except pb_message.DecodeError as exc:
        raise HeaderParseError(f"error unmarshalling header: {exc}") from exc

    logger.debug(
        "read header: version=%d algorithm=%s", header.version, header.v1.algorithm
    )
    return header


def header_to_map(header: Header) -> dict[str, Any]:
    """Return a plain dict of non-empty header fields for logging or inspection.

    Mirrors Go's Header.Map().
    """
    rv: dict[str, Any] = {}
    v1: HeaderV1 = header.v1

    if v1.algorithm:
        rv["algorithm"] = v1.algorithm
    if v1.HasField("created"):
        rv["created"] = v1.created.ToDatetime().isoformat()
    if v1.encoding:
        rv["encoding"] = v1.encoding
    if v1.HasField("length"):
        rv["length"] = v1.length
    if v1.mime_type:
        rv["mime_type"] = v1.mime_type

    kd = v1.key_data
    if kd:
        kd_map: dict[str, Any] = {}
        if kd.HasField("namespace"):
            kd_map["namespace"] = kd.namespace
        if kd.HasField("mount_path"):
            kd_map["mount_path"] = kd.mount_path
        if kd.HasField("key_name"):
            kd_map["key_name"] = kd.key_name
        if kd.key_version:
            kd_map["key_version"] = kd.key_version
        if kd_map:
            rv["key_data"] = kd_map

    if v1.HasField("algo_params"):
        rv["hkdf_algorithm"] = v1.algo_params.hkdfAlgo
        rv["ciphertext_segment_size"] = v1.algo_params.ciphertextSegmentSize

    return rv
