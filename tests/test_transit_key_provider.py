# Copyright IBM Corp. 2025, 2026
# SPDX-License-Identifier: MPL-2.0

"""Acceptance tests for TransitKeyProvider.

Mirrors Go's TestNewTransitKeyProvider, TestGetKeyPair_transitKeyProvider,
and TestDecryptKeyPair_transitKeyProvider from transit_key_provider_test.go.

Requires a running Vault Enterprise instance.  Tests are automatically skipped
when Vault is unreachable (handled by the vault_client fixture in conftest.py).
"""

from __future__ import annotations

import base64

import pytest

from tests.conftest import TEST_KEY_NAME
from vault_envelope._transit_key_provider import TransitKeyProvider
from vault_envelope.exceptions import KeyProviderError
from vault_envelope.key_provider import ProviderConfig

# ── TestNewTransitKeyProvider ─────────────────────────────────────────────────


def test_new_transit_key_provider_happy_path(vault_client, transit_backend) -> None:
    """Construct a provider with a valid config and verify stored fields.

    Go: TestNewTransitKeyProvider — happy path assertions.
    """
    provider = TransitKeyProvider(
        ProviderConfig(
            client=vault_client,
            cache_size=2,
            key_name=TEST_KEY_NAME,
            backend=transit_backend,
            key_bits=128,
            key_version=1,
        )
    )

    assert provider._backend == transit_backend
    assert provider._key_name == TEST_KEY_NAME
    assert provider._key_bits == 128
    assert provider._key_version == 1


@pytest.mark.parametrize(
    "overrides,expected_error",
    [
        # nil client
        ({"client": None}, "missing client"),
        # missing backend
        ({"backend": ""}, "missing backend"),
        # missing key name
        ({"key_name": ""}, "missing key name"),
        # negative cache size
        ({"cache_size": -1}, "cache size must not be negative"),
        # invalid key bits (not 128/256/512)
        ({"key_bits": 24}, "invalid key size: must be 128, 256, or 512"),
        # invalid key version (version 99 does not exist)
        ({"key_version": 99}, "invalid key version"),
    ],
)
def test_new_transit_key_provider_validation(
    vault_client, transit_backend, overrides, expected_error
) -> None:
    """Config validation raises ValueError with Go-parity messages.

    Go: TestNewTransitKeyProvider validation cases + TestCheckCommonConfig.
    """
    base = {
        "client": vault_client,
        "key_name": TEST_KEY_NAME,
        "backend": transit_backend,
        "cache_size": 1,
        "key_bits": 0,
        "key_version": 0,
    }
    base.update(overrides)

    with pytest.raises(ValueError, match=expected_error):
        TransitKeyProvider(ProviderConfig(**base))


def test_new_transit_key_provider_key_not_found(vault_client, transit_backend) -> None:
    """Non-existent key name raises ValueError('key not found').

    Go: 'invalid key name' test case in TestCheckCommonConfig.
    """
    with pytest.raises(ValueError, match="key not found"):
        TransitKeyProvider(
            ProviderConfig(
                client=vault_client,
                key_name="bad-key",
                backend=transit_backend,
                cache_size=1,
            )
        )


def test_new_transit_key_provider_zero_cache_size(vault_client, transit_backend) -> None:
    """cache_size=0 is valid and produces no cache.

    Go: 'zero cache size' test case.
    """
    provider = TransitKeyProvider(
        ProviderConfig(
            client=vault_client,
            key_name=TEST_KEY_NAME,
            backend=transit_backend,
            cache_size=0,
        )
    )
    assert provider._cache is None


# ── TestGetKeyPair_transitKeyProvider ─────────────────────────────────────────


@pytest.mark.parametrize(
    "bits,key_version,cache_size,expected_dek_len,expected_version",
    [
        # "empty config" — defaults: 256-bit DEK, latest version (after rotate → v2)
        (0, 0, 0, 32, 2),
        # "128-bit keys"
        (128, 0, 1, 16, 2),
        # "256-bit keys"
        (256, 0, 1, 32, 2),
        # "512-bit keys"
        (512, 0, 1, 64, 2),
        # "provided key version" — explicit v1
        (0, 1, 1, 32, 1),
        # "zero key version" — gets latest (v2 after rotate)
        (0, 0, 1, 32, 2),
    ],
)
def test_get_key_pair(
    vault_client,
    transit_backend,
    bits,
    key_version,
    cache_size,
    expected_dek_len,
    expected_version,
) -> None:
    """get_key_pair() returns a KeyPair with correct DEK length and version.

    Go: TestGetKeyPair_transitKeyProvider — parameterised cases.
    Key is rotated to v2 before running; zero key_version should return v2.
    """
    # Rotate to v2 so that zero-version returns v2 (mirrors Go test setup).
    vault_client.write(f"{transit_backend}/keys/{TEST_KEY_NAME}/rotate")

    provider = TransitKeyProvider(
        ProviderConfig(
            client=vault_client,
            key_name=TEST_KEY_NAME,
            backend=transit_backend,
            cache_size=cache_size,
            key_bits=bits,
            key_version=key_version,
        )
    )

    kp = provider.get_key_pair()

    assert kp.edk != b""
    assert kp.dek != b""
    assert len(kp.dek) == expected_dek_len
    assert kp.key_version == expected_version

    # Cache is created iff cache_size > 0; get_key_pair does NOT populate it.
    if cache_size > 0:
        assert provider._cache is not None
    else:
        assert provider._cache is None


def test_get_key_pair_invalid_bits(vault_client, transit_backend) -> None:
    """invalid key_bits raises ValueError at construction time.

    Go: 'invalid bits' case in TestGetKeyPair_transitKeyProvider.
    """
    with pytest.raises(ValueError, match="invalid key size"):
        TransitKeyProvider(
            ProviderConfig(
                client=vault_client,
                key_name=TEST_KEY_NAME,
                backend=transit_backend,
                key_bits=24,
            )
        )


# ── TestDecryptKeyPair_transitKeyProvider ─────────────────────────────────────


@pytest.fixture
def v1_v2_ciphertexts(vault_client, transit_backend):
    """Create v1 and v2 ciphertexts using the singular datakey endpoint.

    Go: TestDecryptKeyPair_transitKeyProvider setup — uses datakey/plaintext
    (singular, older endpoint) to create known ciphertexts before rotating.
    """
    # v1 ciphertext — key is still at version 1
    resp = vault_client.write(
        f"{transit_backend}/datakey/plaintext/{TEST_KEY_NAME}"
    )
    v1_ct: str = resp["data"]["ciphertext"]
    v1_pt_b64: str = resp["data"]["plaintext"]
    v1_key = base64.b64decode(v1_pt_b64)

    # Rotate to v2
    vault_client.write(f"{transit_backend}/keys/{TEST_KEY_NAME}/rotate")

    # v2 ciphertext
    resp = vault_client.write(
        f"{transit_backend}/datakey/plaintext/{TEST_KEY_NAME}"
    )
    v2_ct: str = resp["data"]["ciphertext"]
    v2_pt_b64: str = resp["data"]["plaintext"]
    v2_key = base64.b64decode(v2_pt_b64)

    return v1_ct, v1_key, v2_ct, v2_key


def test_decrypt_data_key_v1(vault_client, transit_backend, v1_v2_ciphertexts) -> None:
    """Decrypt a v1 ciphertext and verify the plaintext DEK.

    Go: 'valid ciphertext' case.
    """
    v1_ct, v1_key, _, _ = v1_v2_ciphertexts
    provider = TransitKeyProvider(
        ProviderConfig(
            client=vault_client,
            key_name=TEST_KEY_NAME,
            backend=transit_backend,
            cache_size=1,
        )
    )
    assert provider.decrypt_data_key(v1_ct) == v1_key


def test_decrypt_data_key_v2(vault_client, transit_backend, v1_v2_ciphertexts) -> None:
    """Decrypt a v2 ciphertext and verify the plaintext DEK.

    Go: 'key version 2' case.
    """
    _, _, v2_ct, v2_key = v1_v2_ciphertexts
    provider = TransitKeyProvider(
        ProviderConfig(
            client=vault_client,
            key_name=TEST_KEY_NAME,
            backend=transit_backend,
            cache_size=1,
        )
    )
    assert provider.decrypt_data_key(v2_ct) == v2_key


def test_decrypt_data_key_cache_hit(vault_client, transit_backend, v1_v2_ciphertexts) -> None:
    """Cache hit bypasses Vault; corrupting key_name still succeeds.

    Go: the cache-hit assertion block in TestDecryptKeyPair_transitKeyProvider.
    """
    v1_ct, v1_key, _, _ = v1_v2_ciphertexts
    provider = TransitKeyProvider(
        ProviderConfig(
            client=vault_client,
            key_name=TEST_KEY_NAME,
            backend=transit_backend,
            cache_size=1,
        )
    )

    # First call: populates cache.
    dek = provider.decrypt_data_key(v1_ct)
    assert dek == v1_key

    # Verify cache is populated.
    assert provider._cache is not None
    assert len(provider._cache) == 1
    assert v1_ct in provider._cache

    # Corrupt key name — Vault call would now fail.
    provider._key_name = "bad-key"

    # Cache hit — must still return the correct DEK.
    assert provider.decrypt_data_key(v1_ct) == v1_key


def test_decrypt_data_key_no_cache_fails_after_corruption(
    vault_client, transit_backend, v1_v2_ciphertexts
) -> None:
    """Without a cache, a second decrypt after key corruption fails.

    Go: the 'no caching' else-branch in TestDecryptKeyPair_transitKeyProvider.
    """
    v1_ct, v1_key, _, _ = v1_v2_ciphertexts
    provider = TransitKeyProvider(
        ProviderConfig(
            client=vault_client,
            key_name=TEST_KEY_NAME,
            backend=transit_backend,
            cache_size=0,
        )
    )

    # First call succeeds.
    assert provider.decrypt_data_key(v1_ct) == v1_key
    assert provider._cache is None

    # Corrupt key name.
    provider._key_name = "bad-key"

    # Second call must fail (no cache, Vault will reject bad key name).
    with pytest.raises((KeyProviderError, ValueError)):
        provider.decrypt_data_key(v1_ct)


def test_decrypt_data_key_empty_ciphertext(vault_client, transit_backend) -> None:
    """Empty ciphertext raises.

    Go: 'empty ciphertext' case.
    """
    provider = TransitKeyProvider(
        ProviderConfig(
            client=vault_client,
            key_name=TEST_KEY_NAME,
            backend=transit_backend,
        )
    )
    with pytest.raises((KeyProviderError, ValueError)):
        provider.decrypt_data_key("")


def test_decrypt_data_key_invalid_ciphertext(vault_client, transit_backend) -> None:
    """Malformed ciphertext raises.

    Go: 'invalid ciphertext' case.
    """
    provider = TransitKeyProvider(
        ProviderConfig(
            client=vault_client,
            key_name=TEST_KEY_NAME,
            backend=transit_backend,
        )
    )
    with pytest.raises((KeyProviderError, ValueError)):
        provider.decrypt_data_key("bad-ciphertext")
