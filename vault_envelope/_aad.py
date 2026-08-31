# Copyright IBM Corp. 2025, 2026
# SPDX-License-Identifier: MPL-2.0

"""Single authoritative builder for the Tink AAD used in SDK blobs.

Wire-format rule (byte-identical to the Go SDK):

    tink_aad = preamble + caller_aad

where *preamble* is:

    MAGIC (6 bytes) | LE-uint32 header length (4 bytes) | proto Header (N bytes)

Go reference (envelope_encryption.go):

    aad := append(buffer.Bytes(), opts.aad...)

All encrypt and decrypt paths must call build_aad() so the AAD construction
is never duplicated or diverged.
"""

from __future__ import annotations


def build_aad(preamble: bytes, caller_aad: bytes) -> bytes:
    """Concatenate *preamble* and *caller_aad* into the Tink AAD bytes.

    Args:
        preamble:   The SDK preamble bytes already written to the destination
                    stream (MAGIC + LE header length + serialised proto Header).
        caller_aad: Optional additional authenticated data supplied by the
                    application.  May be empty.

    Returns:
        ``preamble + caller_aad``  (a new bytes object; inputs are not mutated).

    Go equivalent:
        ``aad := append(buffer.Bytes(), opts.aad...)``
    """
    return preamble + caller_aad
