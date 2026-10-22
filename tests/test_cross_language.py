# Copyright IBM Corp. 2026
# SPDX-License-Identifier: MPL-2.0

"""Cross-language parity tests — Go ↔ Python wire-format compatibility.

These tests prove the Python SDK produces and consumes blobs that are
byte-identical to those produced and consumed by the Go SDK.

Each test runs a Go helper binary (tests/helpers/go_encrypt.go or
go_decrypt.go) via subprocess using the *same* live Vault backend, so
the EDK round-trip goes through real Vault Transit operations.

Test matrix
-----------
1. test_go_encrypts_no_aad_python_decrypts
   Go encrypts (no AAD) → Python decrypts → assert plaintext

2. test_go_encrypts_with_aad_python_decrypts
   Go encrypts (with AAD) → Python decrypts → assert plaintext

3. test_python_encrypts_go_decrypts
   Python encrypts (TransitKeyProvider) → Go decrypts → assert plaintext

4. test_python_encrypts_scheduled_go_decrypts
   Python encrypts (ScheduledKeyProvider) → Go decrypts → assert plaintext

5. test_go_encrypts_omit_key_data_python_decrypts
   Go encrypts (omit_key_data=True) → Python decrypts → identifying header
   fields absent, plaintext correct

Requirements
------------
* @pytest.mark.acceptance  — requires a live Vault Enterprise server
* ``go`` binary on PATH    — skipped automatically if not found
* VAULT_ADDR / VAULT_TOKEN env vars (picked up from conftest.py fixtures)

Mirror of Go test functions in envelope_encryption_test.go:
    TestEncryptDecrypt (cross-language direction)
"""

from __future__ import annotations

import datetime
import io
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from tests.conftest import TEST_KEY_NAME, TEST_KEY_NAME_DERIVED
from vault_envelope._scheduled_key_provider import ScheduledKeyProvider
from vault_envelope._streams import new_decrypting_stream, new_encrypting_stream
from vault_envelope._transit_key_provider import TransitKeyProvider
from vault_envelope.key_provider import ProviderConfig

# Path to the Go helpers directory (relative to this file).
_HELPERS_DIR = Path(__file__).parent / "helpers"
_GO_ENCRYPT = str(_HELPERS_DIR / "go_encrypt.go")
_GO_DECRYPT = str(_HELPERS_DIR / "go_decrypt.go")


# ── helpers ───────────────────────────────────────────────────────────────────


def _require_go() -> None:
    """Skip the test if the ``go`` binary is not on PATH."""
    if shutil.which("go") is None:
        pytest.skip("go binary not found on PATH — skipping cross-language test")


class _Sink(io.RawIOBase):
    """Write-only buffer that stays open after tink calls close()."""

    def __init__(self) -> None:
        self._buf = io.BytesIO()

    def write(self, b: bytes | bytearray | memoryview) -> int:  # type: ignore[override]
        n = self._buf.write(bytes(b))
        return n if n is not None else 0

    def writable(self) -> bool:
        return True

    def readable(self) -> bool:
        return False

    def close(self) -> None:
        pass

    def getvalue(self) -> bytes:
        return self._buf.getvalue()


def _go_encrypt(
    *,
    key_name: str,
    backend: str,
    plaintext: str,
    aad: str = "",
    omit_key_data: bool = False,
    vault_addr: str = "http://localhost:8200",
    vault_token: str = "root",
) -> bytes:
    """Run go_encrypt.go via subprocess; return the raw ciphertext bytes."""
    args = [
        "go",
        "run",
        _GO_ENCRYPT,
        f"-key-name={key_name}",
        f"-backend={backend}",
        f"-plaintext={plaintext}",
        f"-aad={aad}",
        f"-vault-addr={vault_addr}",
        f"-vault-token={vault_token}",
    ]
    if omit_key_data:
        args.append("-omit-key-data")

    result = subprocess.run(
        args,
        cwd=str(_HELPERS_DIR),
        capture_output=True,
        check=True,
        text=True,
    )
    hex_blob = result.stdout.strip()
    return bytes.fromhex(hex_blob)


def _go_decrypt(
    *,
    key_name: str,
    backend: str,
    ciphertext: bytes,
    aad: str = "",
    vault_addr: str = "http://localhost:8200",
    vault_token: str = "root",
    use_scheduled: bool = False,
    days_past: int = 1,
    days_future: int = 1,
    interval_hours: int = 24,
) -> bytes:
    """Run go_decrypt.go via subprocess; return the recovered plaintext bytes."""
    args = [
        "go",
        "run",
        _GO_DECRYPT,
        f"-key-name={key_name}",
        f"-backend={backend}",
        f"-ciphertext-hex={ciphertext.hex()}",
        f"-aad={aad}",
        f"-vault-addr={vault_addr}",
        f"-vault-token={vault_token}",
    ]
    if use_scheduled:
        args += [
            "-use-scheduled",
            f"-days-past={days_past}",
            f"-days-future={days_future}",
            f"-interval-hours={interval_hours}",
        ]

    result = subprocess.run(
        args,
        cwd=str(_HELPERS_DIR),
        capture_output=True,
        check=True,
        text=True,
    )
    hex_plaintext = result.stdout.strip()
    return bytes.fromhex(hex_plaintext)


def _vault_coords() -> tuple[str, str]:
    """Return (vault_addr, vault_token) from the environment."""
    return (
        os.environ.get("VAULT_ADDR", "http://localhost:8200"),
        os.environ.get("VAULT_TOKEN", "root"),
    )


# ── Test 1 — Go encrypts (no AAD) → Python decrypts ─────────────────────────


@pytest.mark.acceptance
def test_go_encrypts_no_aad_python_decrypts(vault_client, transit_backend) -> None:  # noqa: ANN001
    """Go encrypts without AAD; Python decrypts and recovers the plaintext.

    Mirror of Go TestEncryptDecrypt — cross-language direction.
    """
    _require_go()
    vault_addr, vault_token = _vault_coords()

    plaintext = b"cross-language test: Go encrypted, Python decrypted, no AAD"

    blob = _go_encrypt(
        key_name=TEST_KEY_NAME,
        backend=transit_backend,
        plaintext=plaintext.decode(),
        aad="",
        vault_addr=vault_addr,
        vault_token=vault_token,
    )

    provider = TransitKeyProvider(
        ProviderConfig(
            client=vault_client,
            key_name=TEST_KEY_NAME,
            backend=transit_backend,
            cache_size=1,
        )
    )

    src = io.BytesIO(blob)
    reader, hdr = new_decrypting_stream(provider, src, aad=b"")
    recovered = reader.read()

    assert recovered == plaintext
    assert hdr.v1.key_data.key_name == TEST_KEY_NAME
    assert hdr.v1.key_data.mount_path == transit_backend


# ── Test 2 — Go encrypts (with AAD) → Python decrypts ────────────────────────


@pytest.mark.acceptance
def test_go_encrypts_with_aad_python_decrypts(vault_client, transit_backend) -> None:  # noqa: ANN001
    """Go encrypts with AAD; Python decrypts using the same AAD."""
    _require_go()
    vault_addr, vault_token = _vault_coords()

    plaintext = b"cross-language test: Go encrypted, Python decrypted, with AAD"
    aad = "cross-language-aad-value"

    blob = _go_encrypt(
        key_name=TEST_KEY_NAME,
        backend=transit_backend,
        plaintext=plaintext.decode(),
        aad=aad,
        vault_addr=vault_addr,
        vault_token=vault_token,
    )

    provider = TransitKeyProvider(
        ProviderConfig(
            client=vault_client,
            key_name=TEST_KEY_NAME,
            backend=transit_backend,
            cache_size=1,
        )
    )

    src = io.BytesIO(blob)
    reader, _ = new_decrypting_stream(provider, src, aad=aad.encode())
    recovered = reader.read()

    assert recovered == plaintext


# ── Test 3 — Python encrypts → Go decrypts ───────────────────────────────────


@pytest.mark.acceptance
def test_python_encrypts_go_decrypts(vault_client, transit_backend) -> None:  # noqa: ANN001
    """Python encrypts (TransitKeyProvider); Go decrypts using the real Go SDK."""
    _require_go()
    vault_addr, vault_token = _vault_coords()

    plaintext = b"cross-language test: Python encrypted, Go decrypted"
    aad = "py-to-go-aad"

    provider = TransitKeyProvider(
        ProviderConfig(
            client=vault_client,
            key_name=TEST_KEY_NAME,
            backend=transit_backend,
            cache_size=1,
        )
    )

    sink = _Sink()
    with new_encrypting_stream(provider, sink, aad=aad.encode()) as w:  # type: ignore[arg-type]
        w.write(plaintext)
    blob = sink.getvalue()

    recovered = _go_decrypt(
        key_name=TEST_KEY_NAME,
        backend=transit_backend,
        ciphertext=blob,
        aad=aad,
        vault_addr=vault_addr,
        vault_token=vault_token,
    )

    assert recovered == plaintext


# ── Test 4 — Python encrypts (ScheduledKeyProvider) → Go decrypts ────────────


@pytest.mark.acceptance
def test_python_encrypts_scheduled_go_decrypts(vault_client, transit_backend) -> None:  # noqa: ANN001
    """Python encrypts with ScheduledKeyProvider; Go ScheduledKeyProvider decrypts.

    Derived keys require a context for every decrypt operation.  The Go helper
    uses ScheduledKeyProvider (via -use-scheduled) so it reconstructs the same
    context when looking up the EDK, mirroring the Python side exactly.
    """
    _require_go()
    vault_addr, vault_token = _vault_coords()

    plaintext = b"cross-language test: Python scheduled, Go decrypted"
    aad = "scheduled-to-go-aad"

    provider = ScheduledKeyProvider(
        ProviderConfig(
            client=vault_client,
            key_name=TEST_KEY_NAME_DERIVED,
            backend=transit_backend,
            days_past=1,
            days_future=1,
            daily_key_interval=datetime.timedelta(hours=24),
            cache_size=1,
        )
    )

    sink = _Sink()
    with new_encrypting_stream(provider, sink, aad=aad.encode()) as w:  # type: ignore[arg-type]
        w.write(plaintext)
    blob = sink.getvalue()

    # Go uses ScheduledKeyProvider with the same window so it can resolve the
    # EDK stored in the header using the derived-key context.
    recovered = _go_decrypt(
        key_name=TEST_KEY_NAME_DERIVED,
        backend=transit_backend,
        ciphertext=blob,
        aad=aad,
        vault_addr=vault_addr,
        vault_token=vault_token,
        use_scheduled=True,
        days_past=1,
        days_future=1,
        interval_hours=24,
    )

    assert recovered == plaintext


# ── Test 5 — Go encrypts (omit_key_data) → Python decrypts ───────────────────


@pytest.mark.acceptance
def test_go_encrypts_omit_key_data_python_decrypts(
    vault_client, transit_backend
) -> None:  # noqa: ANN001
    """Go encrypts with omit_key_data=True; Python decrypts.

    The header must have no mount_path / key_name / namespace fields, but the
    EDK is still present so the Python SDK can decrypt.
    """
    _require_go()
    vault_addr, vault_token = _vault_coords()

    plaintext = b"cross-language test: Go omit_key_data, Python decrypted"

    blob = _go_encrypt(
        key_name=TEST_KEY_NAME,
        backend=transit_backend,
        plaintext=plaintext.decode(),
        omit_key_data=True,
        vault_addr=vault_addr,
        vault_token=vault_token,
    )

    provider = TransitKeyProvider(
        ProviderConfig(
            client=vault_client,
            key_name=TEST_KEY_NAME,
            backend=transit_backend,
            cache_size=1,
        )
    )

    src = io.BytesIO(blob)
    reader, hdr = new_decrypting_stream(provider, src, aad=b"")
    recovered = reader.read()

    assert recovered == plaintext

    # Identifying key-data fields must be absent (Go scrubs them with omit_key_data).
    assert not hdr.v1.key_data.HasField("mount_path")
    assert not hdr.v1.key_data.HasField("key_name")
    assert not hdr.v1.key_data.HasField("namespace")
    # EDK must still be present so decryption was possible.
    assert hdr.v1.key_data.edk != b""
