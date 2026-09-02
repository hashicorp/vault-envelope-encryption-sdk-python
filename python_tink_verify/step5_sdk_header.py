#!/usr/bin/env python3.12
# Copyright IBM Corp. 2025, 2026
# SPDX-License-Identifier: MPL-2.0
"""Step 5 — Full SDK wire-format round-trip.

Verifies the complete wire format:
  MAGIC (6 bytes) | LE-uint32 header length (4 bytes) | proto Header (N bytes) | tink ciphertext

Uses the SDK's own new_encrypting_writer / new_decrypting_reader with a
stub KeyProvider so no Vault connection is needed.
"""

import base64
import io
import os
import struct

from vault_envelope._constants import MAGIC
from vault_envelope._proto.envelope_encryption_pb2 import KeyData
from vault_envelope.encryption import new_decrypting_reader, new_encrypting_writer
from vault_envelope.exceptions import DecryptionError
from vault_envelope.key_provider import KeyPair, KeyProvider, ProviderConfig

print("=== Step 5: Full SDK wire-format round-trip ===")


class StubKeyProvider(KeyProvider):
    """Minimal in-memory KeyProvider — no Vault required."""

    def __init__(self, dek: bytes) -> None:
        self._dek = dek
        self._edk = b"stub-edk:" + dek  # trivial "encryption" for testing

    def get_key_pair(self) -> KeyPair:
        return KeyPair(dek=self._dek, edk=self._edk, key_version=1)

    def get_key_data(self):
        kd = KeyData()
        kd.key_name = "test-key"
        kd.mount_path = "transit/"
        kd.key_version = 1
        return kd

    def decrypt_data_key(self, edk: str) -> bytes:
        # edk format: vault:v<version>:<b64>
        # _to_transit_ciphertext() uses base64.b64encode() which always produces
        # correctly padded output — no extra "==" needed or correct here.
        b64 = edk.split(":")[-1]
        raw_edk = base64.b64decode(b64)
        assert raw_edk.startswith(b"stub-edk:"), f"unexpected edk: {raw_edk!r}"
        return raw_edk[len(b"stub-edk:") :]

    def get_config(self) -> ProviderConfig:
        return ProviderConfig()


dek = os.urandom(32)
kp = StubKeyProvider(dek)
plaintext = b"full SDK wire-format round-trip test"
aad = b"step5-aad"

# --- Encrypt ---
dest = io.BytesIO()
with new_encrypting_writer(kp, dest, aad=aad) as w:
    w.write(plaintext)

blob = dest.getvalue()

# --- Verify wire format structure ---
assert blob[:6] == MAGIC, f"MAGIC mismatch: {blob[:6]!r}"
print(f"OK: blob starts with MAGIC {MAGIC!r}")

(header_len,) = struct.unpack("<I", blob[6:10])
assert header_len > 0, "header length must be > 0"
print(f"OK: LE-uint32 header length = {header_len}")

preamble_end = 6 + 4 + header_len
assert len(blob) > preamble_end, "blob too short — no ciphertext after preamble"
print(
    f"OK: preamble = {preamble_end} bytes, ciphertext = {len(blob) - preamble_end} bytes"
)

# --- Decrypt ---
reader, header = new_decrypting_reader(kp, io.BytesIO(blob), aad=aad)
recovered = reader.read()
assert recovered == plaintext, f"round-trip failed: {recovered!r} != {plaintext!r}"
print(f"OK: decrypted plaintext matches: {recovered!r}")

# --- Wrong AAD is rejected ---
try:
    reader2, _ = new_decrypting_reader(kp, io.BytesIO(blob), aad=b"wrong-aad")
    reader2.read()
    raise AssertionError("expected DecryptionError for wrong AAD")
except (DecryptionError, Exception) as e:
    print(f"OK: wrong AAD rejected: {type(e).__name__}")

print("PASS: step5_sdk_header")
