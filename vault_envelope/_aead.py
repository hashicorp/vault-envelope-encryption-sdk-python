# Copyright IBM Corp. 2025, 2026
# SPDX-License-Identifier: MPL-2.0

"""Internal helper that builds a tink StreamingAead primitive from a raw DEK.

This is the Python port of Go's private setupAead() in envelope_encryption.go:

    subtle.NewAESGCMHKDF(dek, hkdfAlg, len(dek), ciphertextSegmentSize, 0)

The same AES-GCM-HKDF parameters are used so ciphertexts produced by the Go
SDK can be decrypted here and vice versa (cross-language compatibility).
"""

from __future__ import annotations

import logging

from tink import proto_keyset_format, secret_key_access, streaming_aead
from tink.proto import aes_gcm_hkdf_streaming_pb2, common_pb2, tink_pb2

from vault_envelope._constants import DEFAULT_CIPHERTEXT_SEGMENT_SIZE, DEFAULT_HKDF_ALGO
from vault_envelope._proto.envelope_encryption_pb2 import Header
from vault_envelope.exceptions import EncryptionError

# Register tink streaming AEAD primitives once at module import time.
streaming_aead.register()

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

    if len(dek) not in (16, 32, 64):
        raise EncryptionError(
            f"invalid DEK length {len(dek)}: must be 16, 32, or 64 bytes"
        )

    hkdf_hash = _HKDF_HASH_MAP.get(hkdf_algo)
    if hkdf_hash is None:
        raise EncryptionError(f"unsupported HKDF algorithm: {hkdf_algo!r}")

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
                    type_url=(
                        "type.googleapis.com/google.crypto.tink.AesGcmHkdfStreamingKey"
                    ),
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
        "setup_aead: dek_len=%d hkdf=%s segment_size=%d",
        len(dek),
        hkdf_algo,
        segment_size,
    )
    return primitive
