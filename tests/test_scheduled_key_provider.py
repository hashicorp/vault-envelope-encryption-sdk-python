# Copyright IBM Corp. 2025, 2026
# SPDX-License-Identifier: MPL-2.0

"""Acceptance tests for ScheduledKeyProvider.

Mirrors Go's TestNewScheduledKeyProvider, TestGetKeyPair_scheduledKeyProvider,
and TestDecryptKeyPair_scheduledKeyProvider from scheduled_key_provider_test.go.

Requires a running Vault Enterprise instance.  Tests are automatically skipped
when Vault is unreachable (handled by the vault_client fixture in conftest.py).
"""

from __future__ import annotations

import datetime

import pytest

from tests.conftest import TEST_KEY_NAME
from vault_envelope._scheduled_key_provider import ScheduledKeyProvider
from vault_envelope.exceptions import KeyProviderError
from vault_envelope.key_provider import ProviderConfig, _to_transit_ciphertext

# ── TestNewScheduledKeyProvider — key count arithmetic ───────────────────────


@pytest.mark.parametrize(
    "days_past,days_future,interval_hours,expected_num_keys,expected_date_entries",
    [
        # "single key per day": 3 days × 1 key/day = 3 keys
        (1, 1, 24, 3, 3),
        # "zero daysPast and daysFuture": today only → 1 key
        (0, 0, 24, 1, 1),
        # "multiple keys per day": 3 days × 24 keys/day = 72 keys
        (1, 1, 1, 72, 3),
    ],
)
def test_new_scheduled_key_provider_key_counts(
    vault_client,
    transit_backend,
    days_past,
    days_future,
    interval_hours,
    expected_num_keys,
    expected_date_entries,
) -> None:
    """Pre-generated key counts match the expected window × interval arithmetic.

    Go: TestNewScheduledKeyProvider — 'single key per day', 'multiple keys per
    day', and 'zero daysPast and daysFuture' cases.
    """
    provider = ScheduledKeyProvider(
        ProviderConfig(
            client=vault_client,
            key_name=TEST_KEY_NAME,
            backend=transit_backend,
            cache_size=1,
            days_past=days_past,
            days_future=days_future,
            daily_key_interval=datetime.timedelta(hours=interval_hours),
        )
    )

    assert len(provider._keys) == expected_date_entries
    assert provider._key_count() == expected_num_keys

    # Internal field checks (mirrors Go's field assertions).
    assert provider._key_name == TEST_KEY_NAME
    assert provider._backend == transit_backend
    assert provider._interval == datetime.timedelta(hours=interval_hours)


# ── TestNewScheduledKeyProvider — validation ──────────────────────────────────


@pytest.mark.parametrize(
    "overrides,expected_error",
    [
        ({"client": None}, "missing client"),
        ({"backend": ""}, "missing backend"),
        ({"key_name": ""}, "missing key name"),
        ({"cache_size": -1}, "cache size must not be negative"),
        ({"days_past": -1}, "DaysPast cannot be negative"),
        ({"days_future": -1}, "DaysFuture cannot be negative"),
        (
            {"daily_key_interval": datetime.timedelta(0)},
            "DailyKeyInterval must be positive",
        ),
        (
            {"daily_key_interval": datetime.timedelta(hours=-1)},
            "DailyKeyInterval must be positive",
        ),
    ],
)
def test_new_scheduled_key_provider_validation(
    vault_client, transit_backend, overrides, expected_error
) -> None:
    """Config validation raises ValueError with Go-parity messages.

    Go: all error cases in TestNewScheduledKeyProvider.
    """
    base: dict = {
        "client": vault_client,
        "key_name": TEST_KEY_NAME,
        "backend": transit_backend,
        "cache_size": 1,
        "days_past": 1,
        "days_future": 1,
        "daily_key_interval": datetime.timedelta(hours=24),
    }
    base.update(overrides)

    with pytest.raises(ValueError, match=expected_error):
        ScheduledKeyProvider(ProviderConfig(**base))


def test_new_scheduled_key_provider_key_not_found(
    vault_client, transit_backend
) -> None:
    """Non-existent key name raises ValueError('key not found').

    Go: 'invalid key name' case.
    """
    with pytest.raises(ValueError, match="key not found"):
        ScheduledKeyProvider(
            ProviderConfig(
                client=vault_client,
                key_name="bad-key",
                backend=transit_backend,
                cache_size=1,
                days_past=0,
                days_future=0,
                daily_key_interval=datetime.timedelta(hours=24),
            )
        )


def test_new_scheduled_key_provider_zero_cache_size(
    vault_client, transit_backend
) -> None:
    """cache_size=0 is valid and produces no LRU cache.

    Go: 'zero cache size' case.
    """
    provider = ScheduledKeyProvider(
        ProviderConfig(
            client=vault_client,
            key_name=TEST_KEY_NAME,
            backend=transit_backend,
            cache_size=0,
            days_past=0,
            days_future=0,
            daily_key_interval=datetime.timedelta(hours=24),
        )
    )
    assert provider._cache is None


# ── TestGetKeyPair_scheduledKeyProvider ───────────────────────────────────────


@pytest.mark.parametrize(
    "interval_hours,expected_key_count",
    [
        # "single key per day": today only, 1 key
        (24, 1),
        # "key per hour": today only, 24 keys
        (1, 24),
    ],
)
def test_get_key_pair_returns_current_slot(
    vault_client, transit_backend, interval_hours, expected_key_count
) -> None:
    """get_key_pair() returns a valid KeyPair for the current UTC time slot.

    Go: TestGetKeyPair_scheduledKeyProvider.
    """
    provider = ScheduledKeyProvider(
        ProviderConfig(
            client=vault_client,
            key_name=TEST_KEY_NAME,
            backend=transit_backend,
            daily_key_interval=datetime.timedelta(hours=interval_hours),
        )
    )

    kp = provider.get_key_pair()

    assert kp.edk != b""
    assert kp.dek != b""
    assert len(kp.dek) == 32  # default 256-bit key

    # Total key count for today-only window.
    assert provider._key_count() == expected_key_count


# ── TestDecryptKeyPair_scheduledKeyProvider ───────────────────────────────────


def test_decrypt_from_edk_map(vault_client, transit_backend) -> None:
    """In-window EDK resolves from edk_map without a Vault call.

    Go: 'test with caching' — first decrypt; verifies edkMap contains the key.
    """
    provider = ScheduledKeyProvider(
        ProviderConfig(
            client=vault_client,
            key_name=TEST_KEY_NAME,
            backend=transit_backend,
            cache_size=1,
            daily_key_interval=datetime.timedelta(hours=24),
        )
    )

    kp = provider.get_key_pair()
    ciphertext = _to_transit_ciphertext(kp.key_version, kp.edk)

    dek = provider.decrypt_data_key(ciphertext)
    assert dek == kp.dek

    # Verify the ciphertext is in the edk_map.
    assert ciphertext in provider._edk_map


def test_decrypt_cache_hit_after_key_corruption(vault_client, transit_backend) -> None:
    """With caching enabled, second decrypt succeeds even after key name corruption.

    Go: 'make it impossible for the provider to reach the key / validate that
    it's loading from the cache' block in TestDecryptKeyPair_scheduledKeyProvider.

    Note: the in-window edk_map is checked first, so this test uses a ciphertext
    that is in the edk_map; the cache is validated by confirming that corrupt key
    name does not break the result.
    """
    provider = ScheduledKeyProvider(
        ProviderConfig(
            client=vault_client,
            key_name=TEST_KEY_NAME,
            backend=transit_backend,
            cache_size=1,
            daily_key_interval=datetime.timedelta(hours=24),
        )
    )

    kp = provider.get_key_pair()
    ciphertext = _to_transit_ciphertext(kp.key_version, kp.edk)

    # First decrypt — served from edk_map.
    dek = provider.decrypt_data_key(ciphertext)
    assert dek == kp.dek

    # Corrupt key name so Vault would reject any call.
    provider._key_name = "bad-key"
    # Also remove from edk_map to force cache path.
    del provider._edk_map[ciphertext]

    # Populate cache by re-adding manually (mirrors Go's cache.Add behaviour).
    # In the real flow the cache is populated on Vault-fallback decrypts; here
    # we simulate that the key was previously decrypted and cached.
    assert provider._cache is not None
    provider._cache[ciphertext] = kp.dek

    # Cache hit — must still return correct DEK.
    assert provider.decrypt_data_key(ciphertext) == kp.dek


def test_decrypt_without_cache_fails_on_vault_error(
    vault_client, transit_backend
) -> None:
    """Without cache, decrypt of a truncated ciphertext fails.

    Go: 'this should fail without caching' with ciphertext[1:] in
    TestDecryptKeyPair_scheduledKeyProvider.
    """
    provider = ScheduledKeyProvider(
        ProviderConfig(
            client=vault_client,
            key_name=TEST_KEY_NAME,
            backend=transit_backend,
            cache_size=0,
            daily_key_interval=datetime.timedelta(hours=24),
        )
    )

    kp = provider.get_key_pair()
    ciphertext = _to_transit_ciphertext(kp.key_version, kp.edk)

    # Corrupt key name so Vault fallback fails.
    provider._key_name = "bad-key"
    # Remove from edk_map to force the Vault fallback path.
    del provider._edk_map[ciphertext]

    with pytest.raises((KeyProviderError, ValueError)):
        provider.decrypt_data_key(ciphertext[1:])


def test_decrypt_invalid_ciphertext_raises(vault_client, transit_backend) -> None:
    """Completely invalid ciphertext string raises.

    Go: 'error case' at the end of TestDecryptKeyPair_scheduledKeyProvider.
    """
    provider = ScheduledKeyProvider(
        ProviderConfig(
            client=vault_client,
            key_name=TEST_KEY_NAME,
            backend=transit_backend,
            cache_size=0,
            daily_key_interval=datetime.timedelta(hours=24),
        )
    )
    with pytest.raises((KeyProviderError, ValueError)):
        provider.decrypt_data_key("invalid-ciphertext")
