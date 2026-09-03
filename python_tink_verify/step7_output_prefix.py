#!/usr/bin/env python3.12
# Copyright IBM Corp. 2025, 2026
# SPDX-License-Identifier: MPL-2.0
"""Step 7 — OutputPrefixType.RAW enforcement.

Verifies that the Tink keyset built by make_streaming_aead() uses
OutputPrefixType.RAW so that no 5-byte Tink key-ID prefix is prepended
to the ciphertext. This is required for Go ↔ Python byte compatibility
because Go's subtle.NewAESGCMHKDF always produces RAW-prefix ciphertext.
"""

import io
import os

from vault_envelope._crypto import make_streaming_aead

print("=== Step 7: OutputPrefixType.RAW enforcement ===")


class _Sink(io.RawIOBase):
    def __init__(self) -> None:
        self._buf = io.BytesIO()

    def write(self, b):
        return self._buf.write(b)

    def writable(self):
        return True

    def readable(self):
        return False

    def close(self):
        pass

    def getvalue(self):
        return self._buf.getvalue()


# With OutputPrefixType.RAW the ciphertext starts directly with the Tink
# streaming inner-header length byte (1 byte), not a 5-byte key-ID prefix.
# AES-256: inner header = 1 + 32 (salt) + 7 (nonce prefix) = 40 → first byte == 40
# AES-128: inner header = 1 + 16 (salt) + 7 (nonce prefix) = 24 → first byte == 24
#
# With a non-RAW prefix type (e.g. TINK), the first 5 bytes would be:
#   0x01 (version) + 4-byte key ID
# and the inner-header byte would be at position 5, not 0.

dek32 = os.urandom(32)
sa32 = make_streaming_aead(dek32)
sink = _Sink()
enc = sa32.new_encrypting_stream(io.BufferedWriter(sink), b"aad")
enc.write(b"x")
enc.close()
ct32 = sink.getvalue()

assert ct32[0] == 40, (
    f"AES-256 first byte should be 40 (RAW prefix), got {ct32[0]} — "
    "OutputPrefixType is not RAW"
)
print(f"OK: AES-256 ciphertext[0] = {ct32[0]} → OutputPrefixType.RAW confirmed")

dek16 = os.urandom(16)
sa16 = make_streaming_aead(dek16)
sink = _Sink()
enc = sa16.new_encrypting_stream(io.BufferedWriter(sink), b"aad")
enc.write(b"x")
enc.close()
ct16 = sink.getvalue()

assert ct16[0] == 24, (
    f"AES-128 first byte should be 24 (RAW prefix), got {ct16[0]} — "
    "OutputPrefixType is not RAW"
)
print(f"OK: AES-128 ciphertext[0] = {ct16[0]} → OutputPrefixType.RAW confirmed")

print("PASS: step7_output_prefix")
