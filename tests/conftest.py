# Copyright IBM Corp. 2025, 2026
# SPDX-License-Identifier: MPL-2.0

"""Shared pytest fixtures.

Unit tests (test_transit_key_provider.py, test_scheduled_key_provider.py) use
mock clients and run without any Vault server.

The acceptance fixtures below (vault_client, transit_backend) are kept for
future use with the python-acceptance CI job, which spins up a real Vault
Enterprise instance.  They are not used by the regular unit-test job.
"""

from __future__ import annotations

import uuid

import pytest

try:
    import hvac  # type: ignore[import-untyped]
    import requests
except ImportError:
    hvac = None  # type: ignore[assignment]
    requests = None  # type: ignore[assignment]

# ── Constants ──────────────────────────────────────────────────────────────────

TEST_KEY_NAME = "test-key"
TEST_KEY_NAME_DERIVED = "test-key-derived"


# ── Acceptance fixtures (require a running Vault Enterprise instance) ─────────


@pytest.fixture
def vault_client():  # type: ignore[return]  # noqa: ANN201
    """Return an authenticated hvac.Client pointed at the local dev Vault.

    Skips the test if Vault is unreachable or hvac is not installed.
    """
    if hvac is None:
        pytest.skip("hvac is not installed; run: pip install pytfe[vault]")

    client = hvac.Client(url="http://localhost:8200", token="root")

    try:
        health = client.sys.read_health_status(method="GET")
        if hasattr(health, "status_code"):
            pytest.skip(
                f"Vault health check returned HTTP {health.status_code}; "
                "is Vault running in dev mode?"
            )
    except Exception as exc:
        pytest.skip(f"Vault not available at http://localhost:8200: {exc}")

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
