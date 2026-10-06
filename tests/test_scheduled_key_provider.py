# Copyright IBM Corp. 2025, 2026
# SPDX-License-Identifier: MPL-2.0

"""Unit tests for ScheduledKeyProvider (no Vault server required).

All Vault interactions are replaced with a mock client whose ``write`` and
``read`` methods return canned responses that mirror real Vault Transit output.
"""

from __future__ import annotations

import base64
import datetime
from unittest.mock import MagicMock

import hvac.exceptions
import pytest

from vault_envelope._scheduled_key_provider import ScheduledKeyProvider
from vault_envelope.exceptions import KeyProviderError
from vault_envelope.key_provider import ProviderConfig, _to_transit_ciphertext

# ── Helpers ───────────────────────────────────────────────────────────────────

TEST_KEY_NAME = "test-key"
TEST_BACKEND = "transit"

# Fake raw DEK material (32 bytes = 256-bit default).
_FAKE_DEK = b"D" * 32
_FAKE_EDK_BYTES = b"\xaa\xbb\xcc\xdd"


def _key_read_response(versions: list[int] | None = None) -> dict:
    """Return a fake ``client.read(backend/keys/name)`` response."""
    if versions is None:
        versions = [1]
    return {"data": {"keys": {str(v): {} for v in versions}}}


def _derivedkeys_response(keys_per_day: int, version: int = 1) -> dict:
    """Return a fake derivedkeys/plaintext response for one day.

    Mirrors the Vault Enterprise endpoint that returns a map of
    key_index → {ciphertext, plaintext}.
    """
    data: dict = {}
    for i in range(keys_per_day):
        edk_bytes = bytes([i % 256]) + _FAKE_EDK_BYTES
        data[str(i)] = {
            "ciphertext": _to_transit_ciphertext(version, edk_bytes),
            "plaintext": base64.b64encode(_FAKE_DEK).decode(),
        }
    return {"data": data}


def _decrypt_response(dek_bytes: bytes = _FAKE_DEK) -> dict:
    """Return a fake Transit decrypt response."""
    return {"data": {"plaintext": base64.b64encode(dek_bytes).decode()}}


def _make_client(
    *,
    read_response: dict | None = None,
    write_side_effect=None,
    namespace: str = "",
    keys_per_day: int = 1,
    key_version: int = 1,
) -> MagicMock:
    """Build a mock hvac client that handles both read and derivedkeys write."""
    client = MagicMock()
    client.namespace = namespace
    client.read.return_value = (
        read_response if read_response is not None else _key_read_response()
    )
    if write_side_effect is not None:
        client.write.side_effect = write_side_effect
    else:
        client.write.return_value = _derivedkeys_response(keys_per_day, key_version)
    return client


# ── Convenience factory ───────────────────────────────────────────────────────


def _make_provider(
    client: MagicMock,
    *,
    days_past: int = 0,
    days_future: int = 0,
    interval: datetime.timedelta = datetime.timedelta(hours=24),
    cache_size: int = 0,
    key_version: int = 0,
    context: bytes = b"",
    key_bits: int = 0,
) -> ScheduledKeyProvider:
    return ScheduledKeyProvider(
        ProviderConfig(
            client=client,
            key_name=TEST_KEY_NAME,
            backend=TEST_BACKEND,
            cache_size=cache_size,
            days_past=days_past,
            days_future=days_future,
            daily_key_interval=interval,
            key_version=key_version,
            context=context,
            key_bits=key_bits,
        )
    )


# ── TestNewScheduledKeyProvider — key count arithmetic ───────────────────────


@pytest.mark.parametrize(
    "days_past,days_future,interval_hours,expected_num_keys,expected_date_entries",
    [
        # single key per day: 3 days × 1 key/day = 3 keys
        (1, 1, 24, 3, 3),
        # zero daysPast and daysFuture: today only → 1 key
        (0, 0, 24, 1, 1),
        # multiple keys per day: 3 days × 24 keys/day = 72 keys
        (1, 1, 1, 72, 3),
    ],
)
def test_new_scheduled_key_provider_key_counts(
    days_past,
    days_future,
    interval_hours,
    expected_num_keys,
    expected_date_entries,
) -> None:
    """Pre-generated key counts match the expected window × interval arithmetic."""
    keys_per_day = 24 // interval_hours
    client = _make_client(keys_per_day=keys_per_day)

    provider = _make_provider(
        client,
        days_past=days_past,
        days_future=days_future,
        interval=datetime.timedelta(hours=interval_hours),
        cache_size=1,
    )

    assert len(provider._keys) == expected_date_entries
    assert provider._key_count() == expected_num_keys

    assert provider._key_name == TEST_KEY_NAME
    assert provider._backend == TEST_BACKEND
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
def test_new_scheduled_key_provider_validation(overrides, expected_error) -> None:
    """Config validation raises ValueError with Go-parity messages."""
    client = _make_client()
    base: dict = {
        "client": client,
        "key_name": TEST_KEY_NAME,
        "backend": TEST_BACKEND,
        "cache_size": 1,
        "days_past": 1,
        "days_future": 1,
        "daily_key_interval": datetime.timedelta(hours=24),
    }
    base.update(overrides)

    with pytest.raises(ValueError, match=expected_error):
        ScheduledKeyProvider(ProviderConfig(**base))


def test_new_scheduled_key_provider_key_not_found() -> None:
    """None response from key read raises ValueError('key not found')."""
    client = _make_client(read_response=None)
    client.read.return_value = None

    with pytest.raises(ValueError, match="key not found"):
        ScheduledKeyProvider(
            ProviderConfig(
                client=client,
                key_name="bad-key",
                backend=TEST_BACKEND,
                cache_size=1,
                days_past=0,
                days_future=0,
                daily_key_interval=datetime.timedelta(hours=24),
            )
        )


def test_new_scheduled_key_provider_zero_cache_size() -> None:
    """cache_size=0 is valid and produces no LRU cache."""
    client = _make_client()
    provider = _make_provider(client, cache_size=0)
    assert provider._cache is None


# ── TestGetKeyPair_scheduledKeyProvider ───────────────────────────────────────


@pytest.mark.parametrize(
    "interval_hours,expected_key_count",
    [
        # single key per day: today only, 1 key
        (24, 1),
        # one key per hour: today only, 24 keys
        (1, 24),
    ],
)
def test_get_key_pair_returns_current_slot(interval_hours, expected_key_count) -> None:
    """get_key_pair() returns a valid KeyPair for the current UTC time slot."""
    keys_per_day = 24 // interval_hours
    client = _make_client(keys_per_day=keys_per_day)

    provider = _make_provider(
        client,
        interval=datetime.timedelta(hours=interval_hours),
    )

    kp = provider.get_key_pair()

    assert kp.edk != b""
    assert kp.dek != b""
    assert len(kp.dek) == 32  # default 256-bit key

    assert provider._key_count() == expected_key_count


def test_get_key_pair_no_keys_for_today_raises() -> None:
    """get_key_pair() raises KeyProviderError when today has no entry."""
    client = _make_client()
    provider = _make_provider(client)

    # Wipe the internal map to simulate missing date.
    provider._keys.clear()

    with pytest.raises(KeyProviderError, match="no keys configured"):
        provider.get_key_pair()


# ── TestDecryptKeyPair_scheduledKeyProvider ───────────────────────────────────


def test_decrypt_from_edk_map() -> None:
    """In-window EDK resolves from edk_map without a Vault call."""
    client = _make_client()
    provider = _make_provider(client, cache_size=1)

    kp = provider.get_key_pair()
    ciphertext = _to_transit_ciphertext(kp.key_version, kp.edk)

    # Reset write mock so any Vault call would be detectable.
    client.write.reset_mock()

    dek = provider.decrypt_data_key(ciphertext)
    assert dek == kp.dek

    # Vault must NOT have been called — served from edk_map.
    client.write.assert_not_called()

    # Ciphertext must be recorded in the edk_map.
    assert ciphertext in provider._edk_map


def test_decrypt_cache_hit_after_edk_map_removal() -> None:
    """Once in cache, decrypt succeeds even after edk_map entry is removed."""
    client = _make_client()
    provider = _make_provider(client, cache_size=1)

    kp = provider.get_key_pair()
    ciphertext = _to_transit_ciphertext(kp.key_version, kp.edk)

    # Manually populate the LRU cache (simulates a prior out-of-window decrypt).
    assert provider._cache is not None
    provider._cache[ciphertext] = kp.dek

    # Remove from edk_map so only the cache path can serve it.
    del provider._edk_map[ciphertext]

    # Corrupt key name so any Vault fallback would fail.
    provider._key_name = "bad-key"
    client.write.side_effect = Exception("should not be called")

    assert provider.decrypt_data_key(ciphertext) == kp.dek


def test_decrypt_vault_fallback_for_out_of_window_edk() -> None:
    """EDK not in edk_map or cache falls through to Vault decrypt."""
    client = _make_client()
    # Override write to return a decrypt response for the fallback call.
    client.write.return_value = _decrypt_response(_FAKE_DEK)

    provider = _make_provider(client, cache_size=1)

    # Build a ciphertext that was never in the edk_map (e.g. from a past window).
    out_of_window_ct = _to_transit_ciphertext(1, b"\xff\xfe\xfd\xfc")

    dek = provider.decrypt_data_key(out_of_window_ct)
    assert dek == _FAKE_DEK

    # Confirm result was also stored in the LRU cache.
    assert provider._cache is not None
    assert provider._cache.get(out_of_window_ct) == _FAKE_DEK


def test_decrypt_without_cache_vault_fallback_fails() -> None:
    """Without cache, a Vault error on out-of-window EDK propagates."""
    client = _make_client()
    # Build the provider first (needs write to succeed for key pre-generation).
    provider = _make_provider(client, cache_size=0)

    # Now make write raise so the Vault fallback path fails.
    client.write.side_effect = Exception("vault error")

    # Wipe edk_map so the fallback path is forced.
    provider._edk_map.clear()

    with pytest.raises((KeyProviderError, ValueError)):
        provider.decrypt_data_key(_to_transit_ciphertext(1, b"\xff\xfe\xfd\xfc"))


def test_decrypt_without_cache_truncated_ciphertext_fails() -> None:
    """Without cache, truncated ciphertext not in edk_map forces Vault fallback which fails.

    Go: 'this should fail without caching' with ciphertext[1:] in
    TestDecryptKeyPair_scheduledKeyProvider.
    """
    client = _make_client()
    provider = _make_provider(client, cache_size=0)

    kp = provider.get_key_pair()
    ciphertext = _to_transit_ciphertext(kp.key_version, kp.edk)

    # First decrypt succeeds (served from edk_map).
    assert provider.decrypt_data_key(ciphertext) == kp.dek
    assert provider._cache is None

    # Corrupt key name so any Vault fallback fails.
    provider._key_name = "bad-key"
    client.write.side_effect = Exception("vault error")

    # Truncated ciphertext is not in the edk_map — forces failing Vault call.
    with pytest.raises((KeyProviderError, ValueError)):
        provider.decrypt_data_key(ciphertext[1:])


def test_decrypt_invalid_ciphertext_raises() -> None:
    """Completely invalid ciphertext string raises before touching Vault."""
    client = _make_client()
    provider = _make_provider(client)

    with pytest.raises((KeyProviderError, ValueError)):
        provider.decrypt_data_key("invalid-ciphertext")


# ── get_key_data ──────────────────────────────────────────────────────────────


def test_get_key_data() -> None:
    """get_key_data() returns correct key metadata including namespace."""
    client = _make_client(namespace="ns1")
    provider = _make_provider(client, key_version=1)

    kd = provider.get_key_data()
    assert kd.key_name == TEST_KEY_NAME
    assert kd.mount_path == TEST_BACKEND
    assert kd.namespace == "ns1"


def test_get_key_data_empty_namespace() -> None:
    """get_key_data() always sets namespace field (even when empty string)."""
    client = _make_client(namespace="")
    provider = _make_provider(client)

    kd = provider.get_key_data()
    assert kd.key_name == TEST_KEY_NAME
    # namespace is always set on ScheduledKeyProvider (Go parity), empty string here.
    assert kd.namespace == ""


# ── _fetch_keys_for_date — HTTP error branches ────────────────────────────────


@pytest.mark.parametrize(
    "exc_name,match",
    [
        ("Unauthorized", "unauthorized"),
        ("Forbidden", "forbidden"),
        ("RateLimitExceeded", "rate limit"),
        ("VaultDown", "unavailable"),
        ("InternalServerError", "internal server error"),
    ],
)
def test_fetch_keys_vault_http_errors(exc_name: str, match: str) -> None:
    """Vault HTTP errors on the derivedkeys write surface as KeyProviderError."""
    client = _make_client()
    client.write.side_effect = getattr(hvac.exceptions, exc_name)("simulated")
    with pytest.raises(KeyProviderError, match=match):
        _make_provider(client)


def test_fetch_keys_vault_error_catch_all() -> None:
    """An unrecognised VaultError subclass surfaces as KeyProviderError('Vault error')."""

    class OddVaultError(hvac.exceptions.VaultError):
        pass

    client = _make_client()
    client.write.side_effect = OddVaultError("odd")
    with pytest.raises(KeyProviderError, match="Vault error"):
        _make_provider(client)


def test_fetch_keys_generic_exception_raises() -> None:
    """A non-hvac write exception surfaces as KeyProviderError('error fetching')."""
    client = _make_client()
    client.write.side_effect = RuntimeError("network")
    with pytest.raises(KeyProviderError, match="error fetching deriving keys"):
        _make_provider(client)


def test_fetch_keys_nil_response_raises() -> None:
    """None response from derivedkeys write raises KeyProviderError."""
    client = _make_client()
    client.write.return_value = None
    with pytest.raises(KeyProviderError, match="nil response"):
        _make_provider(client)


def test_fetch_keys_non_integer_key_skipped() -> None:
    """Non-integer keys in the response data are silently skipped."""
    client = _make_client(keys_per_day=1)
    # Inject a metadata key alongside the valid slot key.
    client.write.return_value = {
        "data": {
            "metadata": "ignored",
            **_derivedkeys_response(1)["data"],
        }
    }
    provider = _make_provider(client)
    assert provider._key_count() == 1  # metadata entry was skipped


def test_fetch_keys_non_dict_value_raises() -> None:
    """A value in the response that is not a dict raises KeyProviderError."""
    client = _make_client()
    client.write.return_value = {"data": {"0": "not-a-dict"}}
    with pytest.raises(KeyProviderError, match="unexpected type"):
        _make_provider(client)


def test_fetch_keys_missing_edk_raises() -> None:
    """A slot entry without 'ciphertext' raises KeyProviderError."""
    import base64

    client = _make_client()
    client.write.return_value = {
        "data": {"0": {"plaintext": base64.b64encode(b"x" * 32).decode()}}
    }
    with pytest.raises(KeyProviderError, match="did not include EDK"):
        _make_provider(client)


def test_fetch_keys_missing_dek_raises() -> None:
    """A slot entry without 'plaintext' raises KeyProviderError."""
    client = _make_client()
    client.write.return_value = {
        "data": {"0": {"ciphertext": _to_transit_ciphertext(1, b"\x01\x02")}}
    }
    with pytest.raises(KeyProviderError, match="did not include DEK"):
        _make_provider(client)


def test_fetch_keys_bad_b64_dek_raises() -> None:
    """Bad base64 in the plaintext field raises KeyProviderError."""
    client = _make_client()
    client.write.return_value = {
        "data": {
            "0": {
                "ciphertext": _to_transit_ciphertext(1, b"\x01\x02"),
                "plaintext": "!!!notbase64!!!",
            }
        }
    }
    with pytest.raises(KeyProviderError, match="error base64 decoding dek"):
        _make_provider(client)


def test_fetch_keys_negative_key_index_raises() -> None:
    """A negative key index in the response data raises KeyProviderError."""
    client = _make_client(keys_per_day=4)
    client.write.return_value = {
        "data": {
            "-1": {
                "ciphertext": _to_transit_ciphertext(1, b"\x01\x02"),
                "plaintext": "AAAA",
            }
        }
    }
    with pytest.raises(KeyProviderError, match="out of range"):
        _make_provider(client, interval=datetime.timedelta(hours=6))


def test_fetch_keys_partial_response_key_count() -> None:
    """_key_count only counts initialized keys if Vault returns a partial set."""
    client = _make_client(keys_per_day=4)
    # Only return slot 0 out of 4 expected slots
    client.write.return_value = {
        "data": {
            "0": {
                "ciphertext": _to_transit_ciphertext(1, b"\x01\x02"),
                "plaintext": "AAAA",
            }
        }
    }
    provider = _make_provider(client, interval=datetime.timedelta(hours=6))
    assert provider._key_count() == 1


def test_fetch_keys_with_context_sends_context() -> None:
    """Context bytes are base64-encoded and forwarded to the write call."""
    import base64 as _b64

    ctx = b"test-context"
    client = _make_client()
    _make_provider(client, context=ctx)
    call_kwargs = client.write.call_args[1]
    assert call_kwargs.get("context") == _b64.b64encode(ctx).decode()


def test_fetch_keys_with_key_bits_sends_key_bits() -> None:
    """key_bits is forwarded to the write call when non-zero."""
    client = _make_client()
    _make_provider(client, key_bits=128)
    call_kwargs = client.write.call_args[1]
    assert call_kwargs.get("key_bits") == 128


# ── get_key_pair — index out of range ─────────────────────────────────────────


def test_get_key_pair_index_out_of_range_raises() -> None:
    """key_index beyond the slot list raises KeyProviderError."""
    client = _make_client(keys_per_day=1)
    provider = _make_provider(client, interval=datetime.timedelta(hours=24))

    # Force index out of range by clearing the slot list to empty.
    today = list(provider._keys.keys())[0]
    provider._keys[today] = []

    with pytest.raises(KeyProviderError, match="out of range"):
        provider.get_key_pair()


def test_get_key_pair_uninitialized_slot_raises() -> None:
    """Calling get_key_pair for an unpopulated slot raises KeyProviderError."""
    client = _make_client(keys_per_day=24)
    # Return empty data dict so slots are all None
    client.write.return_value = {"data": {}}
    provider = _make_provider(client, interval=datetime.timedelta(hours=1))

    with pytest.raises(KeyProviderError, match="key not initialized for slot"):
        provider.get_key_pair()


# ── Mocked equivalents of acceptance tests (no Vault server required) ─────────
# These cover SDK-layer logic from test_acceptance.py that does not depend on
# real Vault cryptography (key-window arithmetic, cache/edk_map resolution,
# invalid-ciphertext error path, config validation against a mock Vault read).
# Tests that verify actual Vault crypto (real DEK byte lengths from a live
# derivedkeys endpoint) remain in test_acceptance.py.


@pytest.mark.parametrize(
    "days_past,days_future,interval_hours,expected_keys,expected_dates",
    [
        (1, 1, 24, 3, 3),
        (0, 0, 24, 1, 1),
        (1, 1, 1, 72, 3),
    ],
)
def test_new_scheduled_key_provider_key_counts_mocked(
    days_past: int,
    days_future: int,
    interval_hours: int,
    expected_keys: int,
    expected_dates: int,
) -> None:
    """Pre-generated key counts match window × interval arithmetic."""
    keys_per_day = 24 // interval_hours
    client = _make_client(keys_per_day=keys_per_day)
    provider = _make_provider(
        client,
        days_past=days_past,
        days_future=days_future,
        interval=datetime.timedelta(hours=interval_hours),
    )
    assert provider._key_count() == expected_keys
    assert len(provider._keys) == expected_dates


def test_new_scheduled_key_provider_invalid_key_mocked() -> None:
    """Non-existent key name raises ValueError('key not found')."""
    client = MagicMock()
    client.namespace = ""
    client.read.side_effect = hvac.exceptions.InvalidPath("not found")
    with pytest.raises(ValueError, match="key not found"):
        ScheduledKeyProvider(
            ProviderConfig(
                client=client,
                key_name="bad-key",
                backend=TEST_BACKEND,
                daily_key_interval=datetime.timedelta(hours=24),
            )
        )


def test_decrypt_key_pair_scheduled_from_edk_map_mocked() -> None:
    """In-window EDK resolves from edk_map without a Vault call."""
    client = _make_client(keys_per_day=1)
    provider = _make_provider(client, cache_size=1)
    kp = provider.get_key_pair()
    ct = _to_transit_ciphertext(kp.key_version, kp.edk)

    dek = provider.decrypt_data_key(ct)
    assert dek == kp.dek
    assert ct in provider._edk_map
    # Vault write was only called during construction, not during decrypt.
    write_call_count_after_init = client.write.call_count
    provider.decrypt_data_key(ct)
    assert client.write.call_count == write_call_count_after_init


def test_decrypt_key_pair_scheduled_cache_fallback_mocked() -> None:
    """Cache fallback succeeds after edk_map entry is removed."""
    client = _make_client(keys_per_day=1)
    provider = _make_provider(client, cache_size=1)
    kp = provider.get_key_pair()
    ct = _to_transit_ciphertext(kp.key_version, kp.edk)

    # Prime the cache via normal edk_map path.
    dek = provider.decrypt_data_key(ct)
    assert provider._cache is not None
    provider._cache[ct] = dek  # ensure it is cached

    # Remove from edk_map — only cache path can serve it now.
    del provider._edk_map[ct]
    provider._key_name = "bad-key"  # Vault fallback must not be reachable

    assert provider.decrypt_data_key(ct) == kp.dek


def test_decrypt_key_pair_scheduled_invalid_ciphertext_mocked() -> None:
    """Completely invalid ciphertext raises KeyProviderError before Vault."""
    client = _make_client(keys_per_day=1)
    provider = _make_provider(client)
    with pytest.raises(KeyProviderError):
        provider.decrypt_data_key("invalid-ciphertext")
