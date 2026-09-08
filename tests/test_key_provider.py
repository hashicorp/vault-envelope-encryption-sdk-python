# Copyright IBM Corp. 2026
# SPDX-License-Identifier: MPL-2.0

"""Tests for vault_envelope.key_provider — ABCs, data types, and EDK helpers."""

import base64
import datetime
import sys
import types
from unittest.mock import MagicMock

import pytest

from vault_envelope._proto.envelope_encryption_pb2 import KeyData
from vault_envelope._transit_key_provider import TransitKeyProvider
from vault_envelope.exceptions import KeyProviderError
from vault_envelope.key_provider import (
    KeyPair,
    KeyProvider,
    ProviderConfig,
    _decrypt_key,
    _parse_edk_ciphertext,
    _to_transit_ciphertext,
)

# ── KeyPair ───────────────────────────────────────────────────────────────────


def test_keypair_stores_fields() -> None:
    kp = KeyPair(key_version=2, edk=b"\xde\xad", dek=b"\xbe\xef")
    assert kp.key_version == 2
    assert kp.edk == b"\xde\xad"
    assert kp.dek == b"\xbe\xef"


# ── ProviderConfig ────────────────────────────────────────────────────────────


def test_provider_config_defaults() -> None:
    cfg = ProviderConfig()
    assert cfg.client is None
    assert cfg.key_name == ""
    assert cfg.backend == ""
    assert cfg.key_version == 0
    assert cfg.key_bits == 0
    assert cfg.cache_size == 0
    assert cfg.context == b""
    assert cfg.days_past == 0
    assert cfg.days_future == 0
    assert cfg.daily_key_interval == datetime.timedelta(0)


def test_provider_config_accepts_values() -> None:
    cfg = ProviderConfig(
        key_name="mykey",
        backend="transit",
        key_version=3,
        key_bits=256,
        cache_size=10,
        days_past=1,
        days_future=2,
        daily_key_interval=datetime.timedelta(hours=8),
    )
    assert cfg.key_name == "mykey"
    assert cfg.backend == "transit"
    assert cfg.key_version == 3
    assert cfg.daily_key_interval == datetime.timedelta(hours=8)


# ── KeyProvider ABC ───────────────────────────────────────────────────────────


def test_key_provider_cannot_be_instantiated_directly() -> None:
    with pytest.raises(TypeError):
        KeyProvider()  # type: ignore[abstract]


def test_partial_implementation_raises_type_error() -> None:
    class Partial(KeyProvider):
        def get_key_pair(self) -> KeyPair:
            return KeyPair(1, b"", b"")

        # Missing decrypt_data_key and get_key_data

    with pytest.raises(TypeError):
        Partial()  # type: ignore[abstract]


def test_full_implementation_is_instantiable() -> None:
    class Concrete(KeyProvider):
        def get_key_pair(self) -> KeyPair:
            return KeyPair(1, b"edk", b"dek")

        def decrypt_data_key(self, edk: str) -> bytes:
            return b"plaintext"

        def get_key_data(self) -> KeyData:
            return KeyData()

    c = Concrete()
    assert isinstance(c, KeyProvider)


# ── _parse_edk_ciphertext ─────────────────────────────────────────────────────


def test_parse_edk_valid() -> None:
    raw = b"\xde\xad\xbe\xef"
    edk = f"vault:v3:{base64.b64encode(raw).decode()}"
    version, ct = _parse_edk_ciphertext(edk)
    assert version == 3
    assert ct == raw


def test_parse_edk_version_1() -> None:
    raw = b"\x00" * 16
    edk = f"vault:v1:{base64.b64encode(raw).decode()}"
    version, ct = _parse_edk_ciphertext(edk)
    assert version == 1


def test_parse_edk_wrong_prefix_raises() -> None:
    with pytest.raises(KeyProviderError, match="invalid edk format"):
        _parse_edk_ciphertext("notvalid:v1:abc")


def test_parse_edk_missing_version_prefix_raises() -> None:
    with pytest.raises(KeyProviderError, match="invalid edk version segment"):
        _parse_edk_ciphertext("vault:1:abc")


def test_parse_edk_non_numeric_version_raises() -> None:
    with pytest.raises(KeyProviderError, match="failed to parse version"):
        _parse_edk_ciphertext("vault:vXX:abc")


def test_parse_edk_bad_base64_raises() -> None:
    with pytest.raises(KeyProviderError, match="error decoding ciphertext"):
        _parse_edk_ciphertext("vault:v1:!!!notbase64!!!")


def test_parse_edk_wrong_segment_count_raises() -> None:
    with pytest.raises(KeyProviderError, match="invalid edk format"):
        _parse_edk_ciphertext("vault:v1")


# ── _to_transit_ciphertext ────────────────────────────────────────────────────


def test_to_transit_ciphertext_format() -> None:
    raw = b"\xca\xfe\xba\xbe"
    result = _to_transit_ciphertext(2, raw)
    assert result.startswith("vault:v2:")
    assert result == f"vault:v2:{base64.b64encode(raw).decode()}"


def test_round_trip_parse_and_encode() -> None:
    raw = b"\x01\x02\x03\x04\x05"
    encoded = _to_transit_ciphertext(5, raw)
    version, decoded = _parse_edk_ciphertext(encoded)
    assert version == 5
    assert decoded == raw


# ── _decrypt_key ──────────────────────────────────────────────────────────────


@pytest.fixture(autouse=True)
def _patch_hvac_for_key_provider():
    """Inject a minimal hvac.exceptions stub so _decrypt_key can import it."""
    if "hvac" not in sys.modules:
        hvac_mod = types.ModuleType("hvac")
        exc_mod = types.ModuleType("hvac.exceptions")

        class VaultError(Exception):
            pass

        class InvalidPath(VaultError):
            pass

        class Unauthorized(VaultError):
            pass

        class Forbidden(VaultError):
            pass

        class RateLimitExceeded(VaultError):
            pass

        class VaultDown(VaultError):
            pass

        class InternalServerError(VaultError):
            pass

        exc_mod.VaultError = VaultError  # type: ignore[attr-defined]
        exc_mod.InvalidPath = InvalidPath  # type: ignore[attr-defined]
        exc_mod.Unauthorized = Unauthorized  # type: ignore[attr-defined]
        exc_mod.Forbidden = Forbidden  # type: ignore[attr-defined]
        exc_mod.RateLimitExceeded = RateLimitExceeded  # type: ignore[attr-defined]
        exc_mod.VaultDown = VaultDown  # type: ignore[attr-defined]
        exc_mod.InternalServerError = InternalServerError  # type: ignore[attr-defined]
        hvac_mod.exceptions = exc_mod  # type: ignore[attr-defined]
        sys.modules["hvac"] = hvac_mod
        sys.modules["hvac.exceptions"] = exc_mod
        yield
        sys.modules.pop("hvac", None)
        sys.modules.pop("hvac.exceptions", None)
    else:
        yield


def _make_decrypt_client(plaintext_b64: str | None = "AAAA") -> MagicMock:
    """Return a mock client whose write() returns a decrypt response."""
    client = MagicMock()
    if plaintext_b64 is None:
        client.write.return_value = None
    else:
        client.write.return_value = {"data": {"plaintext": plaintext_b64}}
    return client


def test_decrypt_key_success() -> None:
    """Happy path: base64-encoded plaintext is decoded and returned."""
    import base64 as _b64

    dek = b"\xde\xad\xbe\xef" * 8
    client = _make_decrypt_client(_b64.b64encode(dek).decode())
    result = _decrypt_key("transit", "my-key", "vault:v1:abc", "", client)
    assert result == dek


def test_decrypt_key_with_context_sends_context() -> None:
    """When context is provided it is added to the write payload."""
    import base64 as _b64

    dek = b"\x01" * 32
    client = _make_decrypt_client(_b64.b64encode(dek).decode())
    _decrypt_key("transit", "my-key", "vault:v1:abc", "ctx123", client)
    _call_kwargs = client.write.call_args[1]
    assert _call_kwargs.get("context") == "ctx123"


def test_decrypt_key_nil_response_raises() -> None:
    client = _make_decrypt_client(None)
    with pytest.raises(KeyProviderError, match="nil response"):
        _decrypt_key("transit", "my-key", "vault:v1:abc", "", client)


def test_decrypt_key_missing_plaintext_raises() -> None:
    client = MagicMock()
    client.write.return_value = {"data": {}}  # no "plaintext" key
    with pytest.raises(KeyProviderError, match="missing plaintext"):
        _decrypt_key("transit", "my-key", "vault:v1:abc", "", client)


def test_decrypt_key_bad_b64_raises() -> None:
    client = MagicMock()
    client.write.return_value = {"data": {"plaintext": "!!!notbase64!!!"}}
    with pytest.raises(KeyProviderError, match="error decoding dek"):
        _decrypt_key("transit", "my-key", "vault:v1:abc", "", client)


def test_decrypt_key_generic_exception_raises() -> None:
    client = MagicMock()
    client.write.side_effect = RuntimeError("network down")
    with pytest.raises(KeyProviderError, match="error decrypting key"):
        _decrypt_key("transit", "my-key", "vault:v1:abc", "", client)


@pytest.mark.parametrize(
    "exc_name,match",
    [
        ("InvalidPath", "key not found"),
        ("Unauthorized", "unauthorized"),
        ("Forbidden", "forbidden"),
        ("RateLimitExceeded", "rate limit"),
        ("VaultDown", "unavailable"),
        ("InternalServerError", "internal server error"),
    ],
)
def test_decrypt_key_vault_http_errors(exc_name: str, match: str) -> None:
    """Each hvac HTTP error maps to a KeyProviderError with the right message."""
    import hvac.exceptions

    client = MagicMock()
    client.write.side_effect = getattr(hvac.exceptions, exc_name)("simulated")
    with pytest.raises(KeyProviderError, match=match):
        _decrypt_key("transit", "my-key", "vault:v1:abc", "", client)


def test_decrypt_key_vault_error_catch_all() -> None:
    """A VaultError subclass not explicitly listed falls through to VaultError handler."""
    import hvac.exceptions

    class CustomVaultError(hvac.exceptions.VaultError):
        pass

    client = MagicMock()
    client.write.side_effect = CustomVaultError("something odd")
    with pytest.raises(KeyProviderError, match="Vault error"):
        _decrypt_key("transit", "my-key", "vault:v1:abc", "", client)


# ── _check_common_config — remaining branches ─────────────────────────────────


def _config_client(read_response=None) -> MagicMock:  # type: ignore[assignment]
    client = MagicMock()
    client.read.return_value = (
        read_response if read_response is not None else {"data": {"keys": {"1": {}}}}
    )
    return client


def test_check_common_config_generic_exception_raises() -> None:
    """A non-hvac exception from client.read wraps to ValueError('error reading key')."""
    client = MagicMock()
    client.read.side_effect = RuntimeError("timeout")
    with pytest.raises(ValueError, match="error reading key"):
        TransitKeyProvider(
            ProviderConfig(client=client, key_name="k", backend="transit")
        )


def test_check_common_config_vault_error_catch_all() -> None:
    """An unrecognised VaultError subclass raises ValueError('Vault error')."""
    import hvac.exceptions

    class WeirdVaultError(hvac.exceptions.VaultError):
        pass

    client = MagicMock()
    client.read.side_effect = WeirdVaultError("unexpected")
    with pytest.raises(ValueError, match="Vault error"):
        TransitKeyProvider(
            ProviderConfig(client=client, key_name="k", backend="transit")
        )


def test_check_common_config_invalid_path_raises() -> None:
    """InvalidPath from client.read raises ValueError('key not found')."""
    import hvac.exceptions

    client = MagicMock()
    client.read.side_effect = hvac.exceptions.InvalidPath("not there")
    with pytest.raises(ValueError, match="key not found"):
        TransitKeyProvider(
            ProviderConfig(client=client, key_name="missing", backend="transit")
        )
