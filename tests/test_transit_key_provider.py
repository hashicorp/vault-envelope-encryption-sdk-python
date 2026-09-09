# Copyright IBM Corp. 2025, 2026
# SPDX-License-Identifier: MPL-2.0

"""Unit tests for TransitKeyProvider (no Vault server required).

All Vault interactions are replaced with a mock client whose ``write`` and
``read`` methods return canned responses that mirror real Vault Transit output.
"""

from __future__ import annotations

import base64
from unittest.mock import MagicMock

import pytest

from vault_envelope._transit_key_provider import TransitKeyProvider
from vault_envelope.exceptions import KeyProviderError
from vault_envelope.key_provider import ProviderConfig, _to_transit_ciphertext

# ── Helpers ───────────────────────────────────────────────────────────────────

TEST_KEY_NAME = "test-key"
TEST_BACKEND = "transit"
TEST_NAMESPACE = "ns1"

# Fake raw key material — lengths match 128 / 256 / 512-bit key sizes.
_FAKE_DEK_16 = b"A" * 16
_FAKE_DEK_32 = b"B" * 32
_FAKE_DEK_64 = b"C" * 64

# A valid Transit ciphertext string built from fake raw bytes.
_FAKE_EDK_BYTES = b"\x01\x02\x03\x04"
_FAKE_CIPHERTEXT_V1 = _to_transit_ciphertext(1, _FAKE_EDK_BYTES)
_FAKE_CIPHERTEXT_V2 = _to_transit_ciphertext(2, _FAKE_EDK_BYTES)


def _key_read_response(versions: list[int] | None = None) -> dict:
    """Return a fake ``client.read(backend/keys/name)`` response."""
    if versions is None:
        versions = [1]
    return {"data": {"keys": {str(v): {} for v in versions}}}


def _datakeys_response(dek_bytes: bytes, version: int = 1) -> dict:
    """Return a fake batch datakeys/plaintext response (count=1)."""
    return {
        "data": {
            "key_pairs": [
                {
                    "ciphertext": _to_transit_ciphertext(version, _FAKE_EDK_BYTES),
                    "plaintext": base64.b64encode(dek_bytes).decode(),
                }
            ]
        }
    }


def _decrypt_response(dek_bytes: bytes) -> dict:
    """Return a fake Transit decrypt response."""
    return {"data": {"plaintext": base64.b64encode(dek_bytes).decode()}}


def _make_client(
    *,
    read_response: dict | None = None,
    write_response: dict | None = None,
    namespace: str = "",
) -> MagicMock:
    """Build a mock hvac client with sensible defaults."""
    client = MagicMock()
    client.namespace = namespace
    client.read.return_value = (
        read_response if read_response is not None else _key_read_response()
    )
    client.write.return_value = (
        write_response
        if write_response is not None
        else _datakeys_response(_FAKE_DEK_32)
    )
    return client


# ── TestNewTransitKeyProvider ─────────────────────────────────────────────────


def test_new_transit_key_provider_happy_path() -> None:
    """Construct a provider with a valid config and verify stored fields."""
    client = _make_client(read_response=_key_read_response([1]))
    provider = TransitKeyProvider(
        ProviderConfig(
            client=client,
            cache_size=2,
            key_name=TEST_KEY_NAME,
            backend=TEST_BACKEND,
            key_bits=128,
            key_version=1,
        )
    )

    assert provider._backend == TEST_BACKEND
    assert provider._key_name == TEST_KEY_NAME
    assert provider._key_bits == 128
    assert provider._key_version == 1


@pytest.mark.parametrize(
    "overrides,expected_error",
    [
        ({"client": None}, "missing client"),
        ({"backend": ""}, "missing backend"),
        ({"key_name": ""}, "missing key name"),
        ({"cache_size": -1}, "cache size must not be negative"),
        ({"key_bits": 24}, "invalid key size: must be 128, 256, or 512"),
    ],
)
def test_new_transit_key_provider_validation(overrides, expected_error) -> None:
    """Config validation raises ValueError with Go-parity messages."""
    client = _make_client(read_response=_key_read_response([1]))
    base = {
        "client": client,
        "key_name": TEST_KEY_NAME,
        "backend": TEST_BACKEND,
        "cache_size": 1,
        "key_bits": 0,
        "key_version": 0,
    }
    base.update(overrides)

    with pytest.raises(ValueError, match=expected_error):
        TransitKeyProvider(ProviderConfig(**base))


def test_new_transit_key_provider_invalid_key_version() -> None:
    """Requesting a version that Vault doesn't have raises ValueError."""
    client = _make_client(read_response=_key_read_response([1]))  # only v1 exists
    with pytest.raises(ValueError, match="invalid key version"):
        TransitKeyProvider(
            ProviderConfig(
                client=client,
                key_name=TEST_KEY_NAME,
                backend=TEST_BACKEND,
                key_version=99,
            )
        )


def test_new_transit_key_provider_keys_not_in_response() -> None:
    """Response with no 'keys' field raises ValueError('keys not found in response')."""
    client = _make_client(read_response={"data": {}})  # valid resp but missing 'keys'
    with pytest.raises(ValueError, match="keys not found in response"):
        TransitKeyProvider(
            ProviderConfig(
                client=client,
                key_name=TEST_KEY_NAME,
                backend=TEST_BACKEND,
                key_version=1,  # triggers the keys-present check
            )
        )


def test_new_transit_key_provider_key_not_found() -> None:
    """None response from read raises ValueError('key not found')."""
    client = _make_client(read_response=None)
    client.read.return_value = None  # Vault returns None for missing key

    with pytest.raises(ValueError, match="key not found"):
        TransitKeyProvider(
            ProviderConfig(
                client=client,
                key_name="bad-key",
                backend=TEST_BACKEND,
            )
        )


@pytest.mark.parametrize(
    "exc_name, match",
    [
        ("Unauthorized", "unauthorized"),
        ("Forbidden", "forbidden"),
        ("RateLimitExceeded", "rate limit"),
        ("VaultDown", "unavailable"),
        ("InternalServerError", "internal server error"),
    ],
)
def test_new_transit_key_provider_vault_http_errors(exc_name: str, match: str) -> None:
    """Specific Vault HTTP errors raise descriptive ValueError messages."""
    import hvac.exceptions

    client = _make_client()
    client.read.side_effect = getattr(hvac.exceptions, exc_name)("simulated")

    with pytest.raises(ValueError, match=match):
        TransitKeyProvider(
            ProviderConfig(
                client=client,
                key_name=TEST_KEY_NAME,
                backend=TEST_BACKEND,
            )
        )


def test_new_transit_key_provider_zero_cache_size() -> None:
    """cache_size=0 is valid and produces no cache."""
    client = _make_client()
    provider = TransitKeyProvider(
        ProviderConfig(
            client=client,
            key_name=TEST_KEY_NAME,
            backend=TEST_BACKEND,
            cache_size=0,
        )
    )
    assert provider._cache is None


# ── TestGetKeyPair_transitKeyProvider ─────────────────────────────────────────


@pytest.mark.parametrize(
    "bits,key_version,cache_size,dek_bytes,expected_version",
    [
        # default — 256-bit DEK, version 1
        (0, 0, 0, _FAKE_DEK_32, 1),
        # 128-bit keys
        (128, 0, 1, _FAKE_DEK_16, 1),
        # 256-bit keys
        (256, 0, 1, _FAKE_DEK_32, 1),
        # 512-bit keys
        (512, 0, 1, _FAKE_DEK_64, 1),
        # explicit version 1
        (0, 1, 1, _FAKE_DEK_32, 1),
        # version 2
        (0, 0, 1, _FAKE_DEK_32, 2),
    ],
)
def test_get_key_pair(
    bits, key_version, cache_size, dek_bytes, expected_version
) -> None:
    """get_key_pair() returns a KeyPair with correct DEK length and version."""
    client = _make_client(
        read_response=_key_read_response([1, 2]),
        write_response=_datakeys_response(dek_bytes, version=expected_version),
    )
    provider = TransitKeyProvider(
        ProviderConfig(
            client=client,
            key_name=TEST_KEY_NAME,
            backend=TEST_BACKEND,
            cache_size=cache_size,
            key_bits=bits,
            key_version=key_version,
        )
    )

    kp = provider.get_key_pair()

    assert kp.edk != b""
    assert kp.dek != b""
    assert len(kp.dek) == len(dek_bytes)
    assert kp.key_version == expected_version

    if cache_size > 0:
        assert provider._cache is not None
    else:
        assert provider._cache is None


def test_get_key_pair_nil_response_raises() -> None:
    """None response from Transit raises KeyProviderError."""
    client = _make_client()
    client.write.return_value = None

    provider = TransitKeyProvider(
        ProviderConfig(client=client, key_name=TEST_KEY_NAME, backend=TEST_BACKEND)
    )
    with pytest.raises(KeyProviderError, match="nil response"):
        provider.get_key_pair()


def test_get_key_pair_missing_key_pairs_raises() -> None:
    """Response missing key_pairs field raises KeyProviderError."""
    client = _make_client()
    client.write.return_value = {"data": {}}

    provider = TransitKeyProvider(
        ProviderConfig(client=client, key_name=TEST_KEY_NAME, backend=TEST_BACKEND)
    )
    with pytest.raises(KeyProviderError, match="missing key_pairs"):
        provider.get_key_pair()


# ── TestDecryptKeyPair_transitKeyProvider ─────────────────────────────────────


def test_decrypt_data_key_v1() -> None:
    """Decrypt a v1 ciphertext and verify the plaintext DEK."""
    client = _make_client(
        write_response=_decrypt_response(_FAKE_DEK_32),
    )
    provider = TransitKeyProvider(
        ProviderConfig(
            client=client,
            key_name=TEST_KEY_NAME,
            backend=TEST_BACKEND,
            cache_size=1,
        )
    )
    assert provider.decrypt_data_key(_FAKE_CIPHERTEXT_V1) == _FAKE_DEK_32


def test_decrypt_data_key_v2() -> None:
    """Decrypt a v2 ciphertext and verify the plaintext DEK."""
    client = _make_client(
        write_response=_decrypt_response(_FAKE_DEK_32),
    )
    provider = TransitKeyProvider(
        ProviderConfig(
            client=client,
            key_name=TEST_KEY_NAME,
            backend=TEST_BACKEND,
            cache_size=1,
        )
    )
    assert provider.decrypt_data_key(_FAKE_CIPHERTEXT_V2) == _FAKE_DEK_32


def test_decrypt_data_key_cache_hit() -> None:
    """Cache hit bypasses Vault; corrupting key_name still succeeds."""
    client = _make_client(write_response=_decrypt_response(_FAKE_DEK_32))
    provider = TransitKeyProvider(
        ProviderConfig(
            client=client,
            key_name=TEST_KEY_NAME,
            backend=TEST_BACKEND,
            cache_size=1,
        )
    )

    # First call: populates cache via Vault mock.
    dek = provider.decrypt_data_key(_FAKE_CIPHERTEXT_V1)
    assert dek == _FAKE_DEK_32
    assert provider._cache is not None
    assert _FAKE_CIPHERTEXT_V1 in provider._cache

    # Corrupt so any real Vault call would fail.
    provider._key_name = "bad-key"
    client.write.side_effect = Exception("should not be called")

    # Cache hit — must still return the correct DEK.
    assert provider.decrypt_data_key(_FAKE_CIPHERTEXT_V1) == _FAKE_DEK_32


def test_decrypt_data_key_no_cache_fails_after_corruption() -> None:
    """Without a cache, a second decrypt after client failure raises."""
    client = _make_client(write_response=_decrypt_response(_FAKE_DEK_32))
    provider = TransitKeyProvider(
        ProviderConfig(
            client=client,
            key_name=TEST_KEY_NAME,
            backend=TEST_BACKEND,
            cache_size=0,
        )
    )

    # First call succeeds.
    assert provider.decrypt_data_key(_FAKE_CIPHERTEXT_V1) == _FAKE_DEK_32
    assert provider._cache is None

    # Now make the client raise.
    client.write.side_effect = Exception("vault error")

    with pytest.raises((KeyProviderError, ValueError)):
        provider.decrypt_data_key(_FAKE_CIPHERTEXT_V1)


def test_decrypt_data_key_empty_ciphertext_raises() -> None:
    """Empty ciphertext raises before touching Vault.

    Go: 'empty ciphertext' case in TestDecryptKeyPair_transitKeyProvider.
    """
    client = _make_client()
    provider = TransitKeyProvider(
        ProviderConfig(client=client, key_name=TEST_KEY_NAME, backend=TEST_BACKEND)
    )
    with pytest.raises((KeyProviderError, ValueError)):
        provider.decrypt_data_key("")


def test_decrypt_data_key_invalid_ciphertext_raises() -> None:
    """Completely malformed ciphertext raises before touching Vault.

    Go: 'invalid ciphertext' case in TestDecryptKeyPair_transitKeyProvider.
    """
    client = _make_client()
    provider = TransitKeyProvider(
        ProviderConfig(client=client, key_name=TEST_KEY_NAME, backend=TEST_BACKEND)
    )
    with pytest.raises((KeyProviderError, ValueError)):
        provider.decrypt_data_key("bad-ciphertext")


def test_get_key_data_no_namespace() -> None:
    """get_key_data() omits namespace when client.namespace is empty."""
    client = _make_client(namespace="")
    provider = TransitKeyProvider(
        ProviderConfig(
            client=client,
            key_name=TEST_KEY_NAME,
            backend=TEST_BACKEND,
            key_version=1,
        )
    )
    kd = provider.get_key_data()
    assert kd.key_name == TEST_KEY_NAME
    assert kd.mount_path == TEST_BACKEND
    assert kd.key_version == 1
    assert not kd.namespace


def test_get_key_data_with_namespace() -> None:
    """get_key_data() includes namespace when client.namespace is set."""
    client = _make_client(namespace=TEST_NAMESPACE)
    provider = TransitKeyProvider(
        ProviderConfig(
            client=client,
            key_name=TEST_KEY_NAME,
            backend=TEST_BACKEND,
        )
    )
    kd = provider.get_key_data()
    assert kd.namespace == TEST_NAMESPACE


# ── get_key_pair — HTTP error branches ────────────────────────────────────────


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
def test_get_key_pair_vault_http_errors(exc_name: str, match: str) -> None:
    """Vault HTTP errors on the datakeys write are surfaced as KeyProviderError."""
    import hvac.exceptions

    client = _make_client()
    provider = TransitKeyProvider(
        ProviderConfig(client=client, key_name=TEST_KEY_NAME, backend=TEST_BACKEND)
    )
    client.write.side_effect = getattr(hvac.exceptions, exc_name)("simulated")
    with pytest.raises(KeyProviderError, match=match):
        provider.get_key_pair()


def test_get_key_pair_vault_error_catch_all() -> None:
    """An unrecognised VaultError subclass surfaces as KeyProviderError('Vault error')."""
    import hvac.exceptions

    class OddVaultError(hvac.exceptions.VaultError):
        pass

    client = _make_client()
    provider = TransitKeyProvider(
        ProviderConfig(client=client, key_name=TEST_KEY_NAME, backend=TEST_BACKEND)
    )
    client.write.side_effect = OddVaultError("odd")
    with pytest.raises(KeyProviderError, match="Vault error"):
        provider.get_key_pair()


def test_get_key_pair_generic_exception_raises() -> None:
    """A non-hvac write exception surfaces as KeyProviderError('error generating')."""
    client = _make_client()
    provider = TransitKeyProvider(
        ProviderConfig(client=client, key_name=TEST_KEY_NAME, backend=TEST_BACKEND)
    )
    client.write.side_effect = RuntimeError("socket closed")
    with pytest.raises(KeyProviderError, match="error generating data key"):
        provider.get_key_pair()


def test_get_key_pair_key_pairs_empty_list_raises() -> None:
    """key_pairs present but empty list raises KeyProviderError."""
    client = _make_client()
    client.write.return_value = {"data": {"key_pairs": []}}
    provider = TransitKeyProvider(
        ProviderConfig(client=client, key_name=TEST_KEY_NAME, backend=TEST_BACKEND)
    )
    with pytest.raises(KeyProviderError, match="key_pairs is empty"):
        provider.get_key_pair()


def test_get_key_pair_non_dict_kp_data_raises() -> None:
    """key_pairs entry that is not a dict raises KeyProviderError."""
    client = _make_client()
    client.write.return_value = {"data": {"key_pairs": ["not-a-dict"]}}
    provider = TransitKeyProvider(
        ProviderConfig(client=client, key_name=TEST_KEY_NAME, backend=TEST_BACKEND)
    )
    with pytest.raises(KeyProviderError, match="unexpected type"):
        provider.get_key_pair()


def test_get_key_pair_missing_ciphertext_raises() -> None:
    """key_pairs entry with no 'ciphertext' key raises KeyProviderError."""
    client = _make_client()
    client.write.return_value = {
        "data": {"key_pairs": [{"plaintext": base64.b64encode(b"x" * 32).decode()}]}
    }
    provider = TransitKeyProvider(
        ProviderConfig(client=client, key_name=TEST_KEY_NAME, backend=TEST_BACKEND)
    )
    with pytest.raises(KeyProviderError, match="missing ciphertext"):
        provider.get_key_pair()


def test_get_key_pair_missing_plaintext_raises() -> None:
    """key_pairs entry with no 'plaintext' key raises KeyProviderError."""
    client = _make_client()
    client.write.return_value = {
        "data": {"key_pairs": [{"ciphertext": _FAKE_CIPHERTEXT_V1}]}
    }
    provider = TransitKeyProvider(
        ProviderConfig(client=client, key_name=TEST_KEY_NAME, backend=TEST_BACKEND)
    )
    with pytest.raises(KeyProviderError, match="missing plaintext"):
        provider.get_key_pair()


def test_get_key_pair_bad_b64_plaintext_raises() -> None:
    """Bad base64 in plaintext field raises KeyProviderError."""
    client = _make_client()
    client.write.return_value = {
        "data": {"key_pairs": [{"ciphertext": _FAKE_CIPHERTEXT_V1, "plaintext": "!!!"}]}
    }
    provider = TransitKeyProvider(
        ProviderConfig(client=client, key_name=TEST_KEY_NAME, backend=TEST_BACKEND)
    )
    with pytest.raises(KeyProviderError, match="error decoding plaintext"):
        provider.get_key_pair()


def test_get_key_pair_with_context_sends_context() -> None:
    """Context bytes are base64-encoded and passed in the write payload."""
    import base64 as _b64

    ctx = b"my-context"
    client = _make_client()
    provider = TransitKeyProvider(
        ProviderConfig(
            client=client,
            key_name=TEST_KEY_NAME,
            backend=TEST_BACKEND,
            context=ctx,
        )
    )
    provider.get_key_pair()
    call_kwargs = client.write.call_args[1]
    assert call_kwargs.get("context") == _b64.b64encode(ctx).decode()


# ── Mocked equivalents of acceptance tests (no Vault server required) ─────────
# These cover the SDK-layer logic from test_acceptance.py that does not depend
# on real Vault cryptography (config validation, cache behaviour, error paths).
# Tests that verify actual Vault crypto (DEK byte lengths from a real Transit
# endpoint, post-rotate version tracking) remain in test_acceptance.py.


def test_check_common_config_valid_mocked() -> None:
    """Valid config constructs without error."""
    client = _make_client(read_response=_key_read_response([1]))
    TransitKeyProvider(
        ProviderConfig(
            client=client,
            key_name=TEST_KEY_NAME,
            backend=TEST_BACKEND,
            cache_size=1,
        )
    )


def test_check_common_config_invalid_key_name_mocked() -> None:
    """Non-existent key name raises ValueError('key not found')."""
    import hvac.exceptions

    client = MagicMock()
    client.namespace = ""
    client.read.side_effect = hvac.exceptions.InvalidPath("not found")
    with pytest.raises(ValueError, match="key not found"):
        TransitKeyProvider(
            ProviderConfig(
                client=client,
                key_name="bad-key",
                backend=TEST_BACKEND,
            )
        )


def test_check_common_config_invalid_key_version_mocked() -> None:
    """Requesting a version beyond the latest raises ValueError."""
    client = _make_client(read_response=_key_read_response([1]))
    with pytest.raises(ValueError, match="invalid key version"):
        TransitKeyProvider(
            ProviderConfig(
                client=client,
                key_name=TEST_KEY_NAME,
                backend=TEST_BACKEND,
                key_version=99,
            )
        )


@pytest.mark.parametrize("key_bits", [128, 256, 512])
def test_check_common_config_valid_key_bits_mocked(key_bits: int) -> None:
    """Valid key_bits values are accepted without error."""
    client = _make_client(read_response=_key_read_response([1]))
    TransitKeyProvider(
        ProviderConfig(
            client=client,
            key_name=TEST_KEY_NAME,
            backend=TEST_BACKEND,
            key_bits=key_bits,
        )
    )


def test_check_common_config_invalid_key_bits_mocked() -> None:
    """Invalid key_bits raises ValueError before contacting Vault."""
    client = _make_client(read_response=_key_read_response([1]))
    with pytest.raises(ValueError, match="invalid key size"):
        TransitKeyProvider(
            ProviderConfig(
                client=client,
                key_name=TEST_KEY_NAME,
                backend=TEST_BACKEND,
                key_bits=24,
            )
        )


def test_decrypt_key_pair_transit_cache_hit_mocked() -> None:
    """After first decrypt, cache hit bypasses Vault on second call."""
    client = _make_client()
    provider = TransitKeyProvider(
        ProviderConfig(
            client=client,
            key_name=TEST_KEY_NAME,
            backend=TEST_BACKEND,
            cache_size=1,
        )
    )
    kp = provider.get_key_pair()
    ct = _to_transit_ciphertext(kp.key_version, kp.edk)

    client.write.return_value = _decrypt_response(kp.dek)
    dek1 = provider.decrypt_data_key(ct)
    assert provider._cache is not None
    assert ct in provider._cache

    # Corrupt so any Vault call would fail — must still resolve from cache.
    provider._key_name = "bad-key"
    assert provider.decrypt_data_key(ct) == dek1


def test_decrypt_key_pair_transit_no_cache_fails_after_corruption_mocked() -> None:
    """Without a cache, corrupting key_name makes second decrypt fail."""
    client = _make_client()
    provider = TransitKeyProvider(
        ProviderConfig(
            client=client,
            key_name=TEST_KEY_NAME,
            backend=TEST_BACKEND,
            cache_size=0,
        )
    )
    kp = provider.get_key_pair()
    ct = _to_transit_ciphertext(kp.key_version, kp.edk)

    client.write.return_value = _decrypt_response(kp.dek)
    assert provider.decrypt_data_key(ct) == kp.dek
    assert provider._cache is None

    provider._key_name = "bad-key"
    client.write.side_effect = Exception("no such key")
    with pytest.raises(KeyProviderError):
        provider.decrypt_data_key(ct)
