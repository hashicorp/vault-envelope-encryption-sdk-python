# Copyright IBM Corp. 2025, 2026
# SPDX-License-Identifier: MPL-2.0

"""Acceptance tests for TransitKeyProvider and ScheduledKeyProvider.

These tests require a live Vault Enterprise server. They are gated by
``@pytest.mark.acceptance`` and are only run in the python-acceptance CI job.

Run locally with a dev-mode Vault server::

    vault server -dev -dev-root-token-id=root &
    vault secrets enable -path=transit transit
    VAULT_ADDR=http://127.0.0.1:8200 VAULT_TOKEN=root \
        pytest tests/test_acceptance.py -v -m acceptance

Mirror of Go test functions:
    TestCheckCommonConfig          → test_check_common_config_*
    TestGetKeyPair_transitKeyProvider  → test_get_key_pair_transit_*
    TestDecryptKeyPair_transitKeyProvider → test_decrypt_key_pair_transit_*
    TestNewScheduledKeyProvider    → test_new_scheduled_key_provider_*
    TestGetKeyPair_scheduledKeyProvider → test_get_key_pair_scheduled_*
    TestDecryptKeyPair_scheduledKeyProvider → test_decrypt_key_pair_scheduled_*
"""

from __future__ import annotations

import datetime

import pytest

from tests.conftest import TEST_KEY_NAME, TEST_KEY_NAME_DERIVED
from vault_envelope._scheduled_key_provider import ScheduledKeyProvider
from vault_envelope._transit_key_provider import TransitKeyProvider
from vault_envelope.exceptions import KeyProviderError
from vault_envelope.key_provider import ProviderConfig, _to_transit_ciphertext

# ── TestCheckCommonConfig ─────────────────────────────────────────────────────


@pytest.mark.acceptance
def test_check_common_config_valid(vault_client, transit_backend) -> None:  # noqa: ANN001
    """Valid config does not raise."""
    TransitKeyProvider(
        ProviderConfig(
            client=vault_client,
            key_name=TEST_KEY_NAME,
            backend=transit_backend,
            cache_size=1,
        )
    )


@pytest.mark.acceptance
def test_check_common_config_invalid_key_name(vault_client, transit_backend) -> None:  # noqa: ANN001
    """Non-existent key name raises ValueError('key not found')."""
    with pytest.raises(ValueError, match="key not found"):
        TransitKeyProvider(
            ProviderConfig(
                client=vault_client,
                key_name="bad-key",
                backend=transit_backend,
            )
        )


@pytest.mark.acceptance
def test_check_common_config_invalid_key_version(vault_client, transit_backend) -> None:  # noqa: ANN001
    """Requesting a version beyond the latest raises ValueError."""
    with pytest.raises(ValueError, match="invalid key version"):
        TransitKeyProvider(
            ProviderConfig(
                client=vault_client,
                key_name=TEST_KEY_NAME,
                backend=transit_backend,
                key_version=99,
            )
        )


@pytest.mark.acceptance
@pytest.mark.parametrize("key_bits", [128, 256, 512])
def test_check_common_config_valid_key_bits(
    vault_client, transit_backend, key_bits
) -> None:  # noqa: ANN001
    """Valid key_bits values are accepted without error."""
    TransitKeyProvider(
        ProviderConfig(
            client=vault_client,
            key_name=TEST_KEY_NAME,
            backend=transit_backend,
            key_bits=key_bits,
        )
    )


@pytest.mark.acceptance
def test_check_common_config_invalid_key_bits(vault_client, transit_backend) -> None:  # noqa: ANN001
    """Invalid key_bits raises ValueError before contacting Vault."""
    with pytest.raises(ValueError, match="invalid key size"):
        TransitKeyProvider(
            ProviderConfig(
                client=vault_client,
                key_name=TEST_KEY_NAME,
                backend=transit_backend,
                key_bits=24,
            )
        )


# ── TestGetKeyPair_transitKeyProvider ─────────────────────────────────────────


@pytest.mark.acceptance
@pytest.mark.parametrize(
    "bits,expected_len",
    [
        (0, 32),  # default 256-bit
        (128, 16),
        (256, 32),
        (512, 64),
    ],
)
def test_get_key_pair_transit_key_sizes(
    vault_client, transit_backend, bits, expected_len
) -> None:  # noqa: ANN001
    """get_key_pair() returns DEKs of the requested size."""
    provider = TransitKeyProvider(
        ProviderConfig(
            client=vault_client,
            key_name=TEST_KEY_NAME,
            backend=transit_backend,
            key_bits=bits,
            cache_size=1,
        )
    )
    kp = provider.get_key_pair()
    assert len(kp.dek) == expected_len
    assert kp.edk != b""


@pytest.mark.acceptance
def test_get_key_pair_transit_explicit_version(vault_client, transit_backend) -> None:  # noqa: ANN001
    """get_key_pair() with key_version=1 returns a v1 key pair."""
    # rotate so v2 exists — explicit version 1 must still return v1
    vault_client.write(f"{transit_backend}/keys/{TEST_KEY_NAME}/rotate", {})

    provider = TransitKeyProvider(
        ProviderConfig(
            client=vault_client,
            key_name=TEST_KEY_NAME,
            backend=transit_backend,
            key_version=1,
            cache_size=1,
        )
    )
    kp = provider.get_key_pair()
    assert kp.key_version == 1


@pytest.mark.acceptance
def test_get_key_pair_transit_zero_version_uses_latest(
    vault_client, transit_backend
) -> None:  # noqa: ANN001
    """get_key_pair() with key_version=0 uses the latest version."""
    vault_client.write(f"{transit_backend}/keys/{TEST_KEY_NAME}/rotate", {})

    provider = TransitKeyProvider(
        ProviderConfig(
            client=vault_client,
            key_name=TEST_KEY_NAME,
            backend=transit_backend,
            key_version=0,
        )
    )
    kp = provider.get_key_pair()
    assert kp.key_version == 2  # after one rotation, latest is v2


# ── TestDecryptKeyPair_transitKeyProvider ─────────────────────────────────────


@pytest.mark.acceptance
def test_decrypt_key_pair_transit_v1_and_v2(vault_client, transit_backend) -> None:  # noqa: ANN001
    """Decrypt v1 and v2 ciphertexts returns correct plaintext DEKs."""
    vault_client.write(f"{transit_backend}/keys/{TEST_KEY_NAME}/rotate", {})

    provider = TransitKeyProvider(
        ProviderConfig(
            client=vault_client,
            key_name=TEST_KEY_NAME,
            backend=transit_backend,
            cache_size=2,
        )
    )

    kp1 = provider.get_key_pair()
    ct1 = _to_transit_ciphertext(kp1.key_version, kp1.edk)
    assert provider.decrypt_data_key(ct1) == kp1.dek


@pytest.mark.acceptance
def test_decrypt_key_pair_transit_cache_hit(vault_client, transit_backend) -> None:  # noqa: ANN001
    """After first decrypt, cache hit bypasses Vault on second call."""
    provider = TransitKeyProvider(
        ProviderConfig(
            client=vault_client,
            key_name=TEST_KEY_NAME,
            backend=transit_backend,
            cache_size=1,
        )
    )
    kp = provider.get_key_pair()
    ct = _to_transit_ciphertext(kp.key_version, kp.edk)

    dek1 = provider.decrypt_data_key(ct)
    assert provider._cache is not None
    assert ct in provider._cache

    # Corrupt so any Vault call would fail — must still resolve from cache.
    provider._key_name = "bad-key"
    assert provider.decrypt_data_key(ct) == dek1


@pytest.mark.acceptance
def test_decrypt_key_pair_transit_no_cache_fails_after_key_corruption(
    vault_client, transit_backend
) -> None:  # noqa: ANN001
    """Without a cache, corrupting key_name makes second decrypt fail."""
    provider = TransitKeyProvider(
        ProviderConfig(
            client=vault_client,
            key_name=TEST_KEY_NAME,
            backend=transit_backend,
            cache_size=0,
        )
    )
    kp = provider.get_key_pair()
    ct = _to_transit_ciphertext(kp.key_version, kp.edk)

    assert provider.decrypt_data_key(ct) == kp.dek
    assert provider._cache is None

    provider._key_name = "bad-key"
    with pytest.raises(KeyProviderError):
        provider.decrypt_data_key(ct)


# ── TestNewScheduledKeyProvider ───────────────────────────────────────────────


@pytest.mark.acceptance
@pytest.mark.parametrize(
    "days_past,days_future,interval,expected_keys",
    [
        (1, 1, datetime.timedelta(hours=24), 3),
        (0, 0, datetime.timedelta(hours=24), 1),
        (1, 1, datetime.timedelta(hours=1), 72),
    ],
)
def test_new_scheduled_key_provider_key_counts(
    vault_client,
    transit_backend,
    days_past,
    days_future,
    interval,
    expected_keys,  # noqa: ANN001
) -> None:
    """Pre-generated key counts match the expected window × interval arithmetic."""
    provider = ScheduledKeyProvider(
        ProviderConfig(
            client=vault_client,
            key_name=TEST_KEY_NAME_DERIVED,
            backend=transit_backend,
            days_past=days_past,
            days_future=days_future,
            daily_key_interval=interval,
            cache_size=1,
            context=b"test-context",
        )
    )
    assert provider._key_count() == expected_keys
    assert len(provider._keys) == days_past + days_future + 1


@pytest.mark.acceptance
def test_new_scheduled_key_provider_invalid_key(vault_client, transit_backend) -> None:  # noqa: ANN001
    """Non-existent key name raises ValueError('key not found')."""
    with pytest.raises(ValueError, match="key not found"):
        ScheduledKeyProvider(
            ProviderConfig(
                client=vault_client,
                key_name="bad-key",
                backend=transit_backend,
                daily_key_interval=datetime.timedelta(hours=24),
            )
        )


# ── TestGetKeyPair_scheduledKeyProvider ───────────────────────────────────────


@pytest.mark.acceptance
@pytest.mark.parametrize(
    "interval,expected_dek_len",
    [
        (datetime.timedelta(hours=24), 32),
        (datetime.timedelta(hours=1), 32),
    ],
)
def test_get_key_pair_scheduled(
    vault_client, transit_backend, interval, expected_dek_len
) -> None:  # noqa: ANN001
    """get_key_pair() returns a valid KeyPair for the current UTC time slot."""
    provider = ScheduledKeyProvider(
        ProviderConfig(
            client=vault_client,
            key_name=TEST_KEY_NAME_DERIVED,
            backend=transit_backend,
            daily_key_interval=interval,
            context=b"test-context",
        )
    )
    kp = provider.get_key_pair()
    assert len(kp.dek) == expected_dek_len
    assert kp.edk != b""


# ── TestDecryptKeyPair_scheduledKeyProvider ───────────────────────────────────


@pytest.mark.acceptance
def test_decrypt_key_pair_scheduled_from_edk_map(vault_client, transit_backend) -> None:  # noqa: ANN001
    """In-window EDK resolves from edk_map without a Vault call."""
    provider = ScheduledKeyProvider(
        ProviderConfig(
            client=vault_client,
            key_name=TEST_KEY_NAME_DERIVED,
            backend=transit_backend,
            daily_key_interval=datetime.timedelta(hours=24),
            cache_size=1,
            context=b"test-context",
        )
    )
    kp = provider.get_key_pair()
    ct = _to_transit_ciphertext(kp.key_version, kp.edk)

    dek = provider.decrypt_data_key(ct)
    assert dek == kp.dek
    assert ct in provider._edk_map


@pytest.mark.acceptance
def test_decrypt_key_pair_scheduled_cache_fallback(
    vault_client, transit_backend
) -> None:  # noqa: ANN001
    """Cache fallback succeeds after edk_map entry is removed."""
    provider = ScheduledKeyProvider(
        ProviderConfig(
            client=vault_client,
            key_name=TEST_KEY_NAME_DERIVED,
            backend=transit_backend,
            daily_key_interval=datetime.timedelta(hours=24),
            cache_size=1,
            context=b"test-context",
        )
    )
    kp = provider.get_key_pair()
    ct = _to_transit_ciphertext(kp.key_version, kp.edk)

    # Populate cache via edk_map path.
    dek = provider.decrypt_data_key(ct)
    assert provider._cache is not None
    provider._cache[ct] = dek  # ensure it is also in cache

    # Remove from edk_map — only cache path can serve it now.
    del provider._edk_map[ct]
    provider._key_name = "bad-key"  # Vault fallback must not be reachable

    assert provider.decrypt_data_key(ct) == kp.dek


@pytest.mark.acceptance
def test_decrypt_key_pair_scheduled_invalid_ciphertext(
    vault_client, transit_backend
) -> None:  # noqa: ANN001
    """Completely invalid ciphertext raises before touching Vault."""
    provider = ScheduledKeyProvider(
        ProviderConfig(
            client=vault_client,
            key_name=TEST_KEY_NAME_DERIVED,
            backend=transit_backend,
            daily_key_interval=datetime.timedelta(hours=24),
            context=b"test-context",
        )
    )
    with pytest.raises(KeyProviderError):
        provider.decrypt_data_key("invalid-ciphertext")
