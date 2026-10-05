#!/usr/bin/env bash
# Copyright IBM Corp. 2026

# Step 1 — Install the Python SDK (with tink) and verify imports.
# Run from the python SDK root directory.
set -euo pipefail

echo "=== Step 1: Install Python SDK + verify tink imports ==="

python3.12 -m pip install --quiet -e .

python3.12 - <<'EOF'
from tink import streaming_aead, proto_keyset_format, secret_key_access
from tink.proto import aes_gcm_hkdf_streaming_pb2, common_pb2, tink_pb2
from vault_envelope._crypto import make_streaming_aead
from vault_envelope._aad import build_aad

streaming_aead.register()
print("OK: tink imports verified")
print("OK: vault_envelope._crypto imported")
print("OK: vault_envelope._aad imported")
EOF

echo "PASS: step1_install"
