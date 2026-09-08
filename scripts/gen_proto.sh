#!/usr/bin/env bash
# Copyright IBM Corp. 2026

# Regenerate Python protobuf stubs from proto/envelope_encryption.proto.
# Requires grpcio-tools (installed via: pip install -e ".[dev]").
#
# Usage: ./scripts/gen_proto.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
PROTO_SRC="${ROOT_DIR}/proto"
OUT_DIR="${ROOT_DIR}/vault_envelope/_proto"

mkdir -p "${OUT_DIR}"

python3 -m grpc_tools.protoc \
  --proto_path="${PROTO_SRC}" \
  --python_out="${OUT_DIR}" \
  envelope_encryption.proto

echo "Proto stubs written to ${OUT_DIR}"
