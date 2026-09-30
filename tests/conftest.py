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
import uuid

import hvac  # type: ignore[import-untyped]
import pytest

try:
    import requests
except ImportError:
    requests = None  # type: ignore[assignment]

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

    Skips the test if Vault is unreachable.
    """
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
    """Provide a Transit backend mount path with test keys configured.

    Attempts to dynamically mount an isolated transit engine `transit-{uuid}`.
    If dynamic mounts are unsupported by the license or environment, falls back
    to using an existing `transit` mount.
    """
    custom_mount = f"transit-{uuid.uuid4()}"
    mounted_dynamically = False

    try:
        vault_client.sys.enable_secrets_engine(
            backend_type="transit",
            path=custom_mount,
        )
        backend = custom_mount
        mounted_dynamically = True
    except Exception:
        # Fallback to default transit mount (e.g. pre-mounted `vault secrets enable transit`
        # or when dynamic transit mounts are restricted by license)
        backend = os.environ.get("VAULT_TRANSIT_MOUNT", "transit")

    vault_client.write(f"{backend}/keys/{TEST_KEY_NAME}")

    # In Vault 2.0+, /derivedkeys/ requires convergent_encryption=True.
    # In Vault 1.x (such as vault-enterprise:1.21.0-ent), keys for /derivedkeys/ must only have derived=True.
    # Setting convergent_encryption=True in Vault 1.x causes Vault to enforce mandatory per-request
    # context derivation on /derivedkeys/ operations, failing with "missing 'context'".
    # Mirrors Go SDK: key_provider_test.go: providerTestSetup()
    # In Vault 2.0+, /derivedkeys/ requires the KEK to be convergent+derived.
    # In Vault 1.x (such as vault-enterprise:1.21.0-ent), derivedKeyData is nil (or empty).
    # Writing with derived=True or convergent_encryption=True in Vault 1.x forces
    # mandatory per-request context derivation on /derivedkeys/ operations.
    # Mirrors Go SDK exactly: key_provider_test.go: providerTestSetup() lines 290-304:
    #   derivedKeyRequiresConvergent := strings.HasPrefix(health.Version, "2.")
    #   var derivedKeyData map[string]any
    #   if derivedKeyRequiresConvergent {
    #       derivedKeyData = map[string]any{
    #           "derived": "true",
    #           "convergent_encryption": "true",
    #       }
    #   }
    #   client.Logical().Write(fmt.Sprintf("%s/keys/%s", backend, testKeyNameDerived), derivedKeyData)
    server_version = ""
    try:
        health_resp = vault_client.sys.read_health_status(method="GET")
        if isinstance(health_resp, dict):
            server_version = str(health_resp.get("version", ""))
        else:
            server_version = str(
                getattr(health_resp, "json", lambda: {})().get("version", "")
            )
    except Exception:
        server_version = ""

    if not server_version:
        try:
            health_raw = vault_client.adapter.get("/v1/sys/health").json()
            server_version = str(health_raw.get("version", ""))
        except Exception:
            server_version = ""

    if server_version.startswith("2."):
        vault_client.write(
            f"{backend}/keys/{TEST_KEY_NAME_DERIVED}",
            derived=True,
            convergent_encryption=True,
        )
    else:
        # On Vault 1.x, create without derived/convergent payload (nil in Go)
        vault_client.write(f"{backend}/keys/{TEST_KEY_NAME_DERIVED}")

    yield backend

    if mounted_dynamically:
        try:
            vault_client.sys.disable_secrets_engine(path=backend)
        except Exception:
            pass  # best-effort cleanup
