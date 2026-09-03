# Copyright IBM Corp. 2025, 2026
# SPDX-License-Identifier: MPL-2.0

"""Single authoritative factory for the Tink StreamingAead primitive.

This is the Python workaround for Go's:

    subtle.NewAESGCMHKDF(dek, hkdfAlgo, len(dek), ciphertextSegmentSize, 0)

Python has no public equivalent, so we hand-build a proto keyset and load it
via proto_keyset_format.parse with secret_key_access.TOKEN.

All parameters must match the Go SDK exactly for cross-language compatibility:
    - OutputPrefixType.RAW       (no Tink key-ID prefix prepended)
    - hkdf_hash_type = SHA256
    - derived_key_size = len(dek)  (16 → AES-128, 32 → AES-256)
    - ciphertext_segment_size = 1_024_768
"""

from __future__ import annotations

import logging

from tink import proto_keyset_format, secret_key_access, streaming_aead
from tink.proto import aes_gcm_hkdf_streaming_pb2, common_pb2, tink_pb2

# Register tink streaming AEAD primitives once at module import time.
streaming_aead.register()

logger = logging.getLogger(__name__)

_TINK_KEY_TYPE_URL = "type.googleapis.com/google.crypto.tink.AesGcmHkdfStreamingKey"

# Valid DEK sizes in bytes → AES-128 (16), AES-256 (32).
# Matches Go's tink subtle.NewAESGCMHKDF which only accepts 16 or 32.
_VALID_DEK_SIZES = frozenset({16, 32})


def make_streaming_aead(
    dek: bytes,
    *,
    hkdf_hash: int = common_pb2.SHA256,
    segment_size: int = 1_024_768,
) -> streaming_aead.StreamingAead:
    """Build a Tink StreamingAead from a raw DEK.

    This is the single place in the SDK where a StreamingAead is constructed.
    All callers — encryption.py, _aead.py, and tests — must go through here so
    that the Tink parameters are never duplicated.

    Args:
        dek:          Raw data-encryption key; must be 16 or 32 bytes.
        hkdf_hash:    Tink hash enum for HKDF (default: SHA256).
        segment_size: Ciphertext segment size in bytes (default: 1_024_768).

    Returns:
        A ``streaming_aead.StreamingAead`` primitive ready for streaming.

    Raises:
        ValueError: if *dek* length is not 16 or 32 bytes.
    """
    if len(dek) not in _VALID_DEK_SIZES:
        raise ValueError(f"invalid DEK length {len(dek)}: must be 16 or 32 bytes")

    key_proto = aes_gcm_hkdf_streaming_pb2.AesGcmHkdfStreamingKey(
        version=0,
        params=aes_gcm_hkdf_streaming_pb2.AesGcmHkdfStreamingParams(
            ciphertext_segment_size=segment_size,
            derived_key_size=len(dek),
            hkdf_hash_type=hkdf_hash,
        ),
        key_value=dek,
    )

    keyset = tink_pb2.Keyset(
        primary_key_id=1,
        key=[
            tink_pb2.Keyset.Key(
                key_data=tink_pb2.KeyData(
                    type_url=_TINK_KEY_TYPE_URL,
                    value=key_proto.SerializeToString(),
                    key_material_type=tink_pb2.KeyData.SYMMETRIC,
                ),
                status=tink_pb2.KeyStatusType.ENABLED,
                key_id=1,
                output_prefix_type=tink_pb2.OutputPrefixType.RAW,
            )
        ],
    )

    handle = proto_keyset_format.parse(
        keyset.SerializeToString(), secret_key_access.TOKEN
    )
    primitive = handle.primitive(streaming_aead.StreamingAead)
    logger.debug(
        "make_streaming_aead: dek_len=%d segment_size=%d",
        len(dek),
        segment_size,
    )
    return primitive
