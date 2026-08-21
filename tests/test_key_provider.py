# Copyright IBM Corp. 2025, 2026
# SPDX-License-Identifier: MPL-2.0

"""Tests for vault_envelope.key_provider — ABCs, data types, and EDK helpers."""

import base64
import datetime

import pytest

from vault_envelope._proto.envelope_encryption_pb2 import KeyData
from vault_envelope.exceptions import KeyProviderError
from vault_envelope.key_provider import (
    KeyPair,
    KeyProvider,
    ProviderConfig,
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
