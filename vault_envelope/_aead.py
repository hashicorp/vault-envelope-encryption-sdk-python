# Copyright IBM Corp. 2025, 2026
# SPDX-License-Identifier: MPL-2.0

"""Internal AEAD setup helper — bridges Header metadata to _crypto.make_streaming_aead.

This module translates header algo_params (HKDF algorithm, segment size) into
the parameters accepted by make_streaming_aead() and maps string algo names to
Tink hash enum values.

All raw Tink primitive construction lives in _crypto.py; this module only
reads the header and dispatches.
"""

from __future__ import annotations

import logging

from tink import streaming_aead
from tink.proto import common_pb2

from vault_envelope._constants import DEFAULT_CIPHERTEXT_SEGMENT_SIZE, DEFAULT_HKDF_ALGO
from vault_envelope._crypto import make_streaming_aead
from vault_envelope._proto.envelope_encryption_pb2 import Header
from vault_envelope.exceptions import EncryptionError

logger = logging.getLogger(__name__)

_HKDF_HASH_MAP: dict[str, int] = {
    "SHA1": common_pb2.SHA1,
    "SHA256": common_pb2.SHA256,
    "SHA384": common_pb2.SHA384,
    "SHA512": common_pb2.SHA512,
}


def setup_aead(header: Header, dek: bytes) -> streaming_aead.StreamingAead:
    """Construct a tink StreamingAead primitive for the given *header* and *dek*.

    Reads algo_params from the header's HeaderV1 if present; falls back to the
    SDK defaults (SHA256, 1_024_768) otherwise.  The DEK length determines the
    AES key size (16 → AES-128, 32 → AES-256).

    Raises EncryptionError if the DEK length or hash algorithm is invalid.
    """
    v1 = header.v1

    if header.HasField("v1") and v1.HasField("algo_params"):
        hkdf_algo = v1.algo_params.hkdfAlgo or DEFAULT_HKDF_ALGO
        segment_size = (
            v1.algo_params.ciphertextSegmentSize or DEFAULT_CIPHERTEXT_SEGMENT_SIZE
        )
    else:
        hkdf_algo = DEFAULT_HKDF_ALGO
        segment_size = DEFAULT_CIPHERTEXT_SEGMENT_SIZE

    hkdf_hash = _HKDF_HASH_MAP.get(hkdf_algo)
    if hkdf_hash is None:
        raise EncryptionError(f"unsupported HKDF algorithm: {hkdf_algo!r}")

    try:
        primitive = make_streaming_aead(
            dek, hkdf_hash=hkdf_hash, segment_size=segment_size
        )
    except ValueError as exc:
        raise EncryptionError(str(exc)) from exc

    logger.debug(
        "setup_aead: dek_len=%d hkdf=%s segment_size=%d",
        len(dek),
        hkdf_algo,
        segment_size,
    )
    return primitive
