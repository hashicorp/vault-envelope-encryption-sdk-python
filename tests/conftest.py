# Copyright IBM Corp. 2025, 2026
# SPDX-License-Identifier: MPL-2.0

"""Shared pytest fixtures.

Unit tests (test_transit_key_provider.py, test_scheduled_key_provider.py) use
mock clients and run without any Vault server.

The acceptance fixtures below (vault_client, transit_backend) are used by the
python-acceptance CI job, which spins up a real Vault Enterprise instance.
They are gated by ``@pytest.mark.acceptance`` so they are skipped during the
regular unit-test job.

Vault connection parameters are read from environment variables so CI can
inject them without code changes:

    VAULT_ADDR   — base URL of the Vault server (default: http://localhost:8200)
    VAULT_TOKEN  — root token for the dev-mode server  (default: root)
"""

from __future__ import annotations

import os
import sys
import types
import uuid

import pytest

# Try the real hvac first (present when [vault] extras are installed).
# Only fall back to a minimal stub when hvac is absent, so that test files
# can import vault_envelope modules that have ``import hvac.exceptions`` at
# module level without failing during pytest collection.
try:
    import hvac  # type: ignore[import-untyped]
    import requests
except ImportError:
    hvac = None  # type: ignore[assignment]
    requests = None  # type: ignore[assignment]

# ── hvac stub ─────────────────────────────────────────────────────────────────
# Inject a minimal hvac stub only when the real package is absent.
# This runs at module level so the stub is in sys.modules before any test
# module is imported (fixtures run too late for module-level source imports).

if "hvac" not in sys.modules:
    _hvac_mod = types.ModuleType("hvac")
    _exc_mod = types.ModuleType("hvac.exceptions")

    class _VaultError(Exception):
        pass

    class _InvalidPath(_VaultError):
        pass

    class _Unauthorized(_VaultError):
        pass

    class _Forbidden(_VaultError):
        pass

    class _RateLimitExceeded(_VaultError):
        pass

    class _VaultDown(_VaultError):
        pass

    class _InternalServerError(_VaultError):
        pass

    _exc_mod.VaultError = _VaultError  # type: ignore[attr-defined]
    _exc_mod.InvalidPath = _InvalidPath  # type: ignore[attr-defined]
    _exc_mod.Unauthorized = _Unauthorized  # type: ignore[attr-defined]
    _exc_mod.Forbidden = _Forbidden  # type: ignore[attr-defined]
    _exc_mod.RateLimitExceeded = _RateLimitExceeded  # type: ignore[attr-defined]
    _exc_mod.VaultDown = _VaultDown  # type: ignore[attr-defined]
    _exc_mod.InternalServerError = _InternalServerError  # type: ignore[attr-defined]
    _hvac_mod.exceptions = _exc_mod  # type: ignore[attr-defined]
    sys.modules["hvac"] = _hvac_mod
    sys.modules["hvac.exceptions"] = _exc_mod

# ── Constants ──────────────────────────────────────────────────────────────────

TEST_KEY_NAME = "test-key"
TEST_KEY_NAME_DERIVED = "test-key-derived"


# ── pytest marks ──────────────────────────────────────────────────────────────


def pytest_configure(config: pytest.Config) -> None:
    """Register the ``acceptance`` mark so -m acceptance works without warnings."""
    config.addinivalue_line(
        "markers",
        "acceptance: mark test as requiring a live Vault Enterprise server",
    )


# ── Acceptance fixtures (require a running Vault Enterprise instance) ─────────


@pytest.fixture
def vault_client():  # type: ignore[return]  # noqa: ANN201
    """Return an authenticated hvac.Client pointed at the configured Vault.

    Connection parameters come from environment variables so CI can inject them:
        VAULT_ADDR   — defaults to http://localhost:8200
        VAULT_TOKEN  — defaults to root

    Skips the test if Vault is unreachable or hvac is not installed.
    """
    if hvac is None:
        pytest.skip("hvac is not installed; run: pip install pytfe[vault]")

    url = os.environ.get("VAULT_ADDR", "http://localhost:8200")
    token = os.environ.get("VAULT_TOKEN", "root")

    client = hvac.Client(url=url, token=token)

    try:
        health = client.sys.read_health_status(method="GET")
        if hasattr(health, "status_code"):
            pytest.skip(
                f"Vault health check returned HTTP {health.status_code}; "
                "is Vault running in dev mode?"
            )
    except Exception as exc:
        pytest.skip(f"Vault not available at {url}: {exc}")

    return client


@pytest.fixture
def transit_backend(vault_client):  # type: ignore[return]  # noqa: ANN001, ANN201
    """Mount a unique Transit backend, create test keys, yield the mount path.

    Tears down the mount after each test.
    """
    backend = f"transit-{uuid.uuid4()}"

    vault_client.sys.enable_secrets_engine(
        backend_type="transit",
        path=backend,
    )

    vault_client.write(f"{backend}/keys/{TEST_KEY_NAME}")
    vault_client.write(
        f"{backend}/keys/{TEST_KEY_NAME_DERIVED}",
        derived=True,
    )

    yield backend

    try:
        vault_client.sys.disable_secrets_engine(path=backend)
    except Exception:
        pass  # best-effort cleanup
