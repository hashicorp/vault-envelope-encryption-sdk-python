# Copyright IBM Corp. 2025, 2026
# SPDX-License-Identifier: MPL-2.0

"""Shared pytest fixtures for Vault acceptance tests.

Python equivalent of providerTestSetup() in key_provider_test.go.

These fixtures are only exercised by the acceptance test suite which requires
a running Vault Enterprise instance.  When Vault is unreachable the fixtures
call pytest.skip() so that the regular unit-test CI job is never broken.

Usage::

    def test_something(vault_client, transit_backend):
        ...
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

# ── Constants (mirrors Go's testKeyName / testKeyNameDerived) ─────────────────

TEST_KEY_NAME = "test-key"
TEST_KEY_NAME_DERIVED = "test-key-derived"


# ── Fixtures ──────────────────────────────────────────────────────────────────


@pytest.fixture
def vault_client():  # type: ignore[return]  # noqa: ANN201
    """Return an authenticated hvac.Client pointed at the local dev Vault.

    Skips the test if Vault is unreachable or hvac is not installed.

    Go: the client construction at the top of providerTestSetup().
    """
    if hvac is None:
        pytest.skip("hvac is not installed; run: pip install pytfe[vault]")

    client = hvac.Client(url="http://localhost:8200", token="root")

    try:
        health = client.sys.read_health_status(method="GET")
        # hvac returns a Response object when the status code is non-200; a
        # sealed or uninitialized Vault returns non-200, so check both.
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

    Go: providerTestSetup() — mounts transit-<uuid>, creates test-key and
    test-key-derived (derived=true).
    """
    backend = f"transit-{uuid.uuid4()}"

    # Mount a fresh Transit secrets engine at a unique path.
    vault_client.sys.enable_secrets_engine(
        backend_type="transit",
        path=backend,
    )

    # Create the standard AES-256-GCM key used by most tests.
    # Go: client.Logical().Write(fmt.Sprintf("%s/keys/%s", backend, testKeyName), nil)
    vault_client.write(f"{backend}/keys/{TEST_KEY_NAME}")

    # Create a key with derived=true for context-derivation tests.
    # Go: client.Logical().Write(fmt.Sprintf("%s/keys/%s", backend, testKeyNameDerived), data)
    vault_client.write(
        f"{backend}/keys/{TEST_KEY_NAME_DERIVED}",
        derived=True,
    )

    yield backend

    # Teardown — unmount the backend so each test gets a clean slate.
    try:
        vault_client.sys.disable_secrets_engine(path=backend)
    except Exception:
        pass  # best-effort cleanup
