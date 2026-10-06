# Copyright IBM Corp. 2026
# SPDX-License-Identifier: MPL-2.0

"""Abstract KeyProvider base class and shared data types.

Python equivalents of Go's KeyProvider interface, KeyPair struct, and
ProviderConfig struct from key_provider.go.

Concrete providers (TransitKeyProvider, ScheduledKeyProvider) live in
_transit_key_provider.py and _scheduled_key_provider.py and depend on a
live Vault client.  Only the client-free parts land here.
"""

from __future__ import annotations

import base64
import datetime
import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

import hvac.exceptions

from vault_envelope._proto.envelope_encryption_pb2 import KeyData
from vault_envelope.exceptions import KeyProviderError

logger = logging.getLogger(__name__)


@dataclass
class KeyPair:
    """A plaintext data key and its Vault Transit encryption.

    Go equivalent: type KeyPair struct { KeyVersion int; EDK []byte; DEK []byte }
    """

    key_version: int
    edk: bytes  # encrypted data key (Transit ciphertext bytes)
    dek: bytes  # plaintext data key (never leaves process memory)


@dataclass
class ProviderConfig:
    """Configuration for TransitKeyProvider and ScheduledKeyProvider.

    Go equivalent: type ProviderConfig struct { ... }
    """

    # An authenticated hvac.Client instance pointed at the Vault server.
    client: Any = None

    # The name of the Transit key used for DEK encryption / derivation.
    key_name: str = ""

    # The Transit backend mount path (e.g. "transit").
    backend: str = ""

    # Specific key version to use; 0 means latest.
    key_version: int = 0

    # DEK size in bits: 128, 256, or 512.  0 → server default (256).
    key_bits: int = 0

    # LRU cache capacity for decrypted DEKs; 0 disables caching.
    cache_size: int = 0

    # Context for Transit key derivation (only when derived=true on the key).
    context: bytes = field(default_factory=bytes)

    # ── ScheduledKeyProvider-only fields ─────────────────────────────────────

    # Days in the past for which to pre-generate keys.
    days_past: int = 0

    # Days into the future for which to pre-generate keys.
    days_future: int = 0

    # Each pre-generated key covers this time interval.
    daily_key_interval: datetime.timedelta = field(
        default_factory=lambda: datetime.timedelta(0)
    )


class KeyProvider(ABC):
    """Interface that all concrete key providers must implement.

    Go equivalent:
        type KeyProvider interface {
            GetKeyPair() (*KeyPair, error)
            DecryptDataKey(edk string) ([]byte, error)
            GetKeyData() KeyData
        }
    """

    @abstractmethod
    def get_key_pair(self) -> KeyPair:
        """Generate (or retrieve) a KeyPair for the current time.

        Each call to TransitKeyProvider returns a fresh DEK.
        ScheduledKeyProvider may return the same key within a time interval.

        Raises KeyProviderError on failure.
        """

    @abstractmethod
    def decrypt_data_key(self, edk: str) -> bytes:
        """Decrypt an encrypted data key string and return the plaintext DEK.

        *edk* is in Vault Transit ciphertext format: ``vault:v{n}:{b64}``.

        Raises KeyProviderError on failure.
        """

    @abstractmethod
    def get_key_data(self) -> KeyData:
        """Return key metadata to embed in the Header.

        Includes key_name, mount_path, key_version, and optionally namespace.
        """


# ── EDK format helpers ────────────────────────────────────────────────────────
# Go: parseEDKCiphertext, toTransitCiphertext in key_provider.go


def _parse_edk_ciphertext(edk: str) -> tuple[int, bytes]:
    """Parse a Vault Transit ciphertext string into (version, raw_bytes).

    Expected format: ``vault:v{n}:{base64}``

    Raises KeyProviderError for malformed input.

    Note: the Go SDK raises ``"invalid edk"`` for a bad format.  Python raises
    ``"invalid edk format: ..."`` (includes the offending value) to aid debugging.
    This is an intentional Python-only improvement — callers should test for
    KeyProviderError rather than matching the message string exactly.
    """
    parts = edk.split(":")
    if len(parts) != 3 or parts[0] != "vault":
        raise KeyProviderError(f"invalid edk format: {edk!r}")

    version_str = parts[1]
    if not version_str.startswith("v"):
        raise KeyProviderError(f"invalid edk version segment: {version_str!r}")

    try:
        version = int(version_str[1:])
    except ValueError as exc:
        raise KeyProviderError(f"failed to parse version from EDK: {exc}") from exc

    if version < 0:
        raise KeyProviderError(f"invalid edk version: {version}")

    try:
        ciphertext = base64.b64decode(parts[2], validate=True)
    except Exception as exc:
        raise KeyProviderError(f"error decoding ciphertext: {exc}") from exc

    return version, ciphertext


def _to_transit_ciphertext(version: int, ciphertext: bytes) -> str:
    """Encode a (version, raw_bytes) pair as a Vault Transit ciphertext string.

    Go: fmt.Sprintf("vault:v%d:%s", version, base64.StdEncoding.EncodeToString(ciphertext))
    """
    if version < 0:
        raise KeyProviderError(f"invalid version: {version}")
    if not ciphertext:
        raise KeyProviderError("ciphertext cannot be blank")
    return f"vault:v{version}:{base64.b64encode(ciphertext).decode()}"


# ── Shared Vault helpers ───────────────────────────────────────────────────────
# Go equivalent: decryptKey in key_provider.go


def _decrypt_key(
    backend: str,
    key_name: str,
    edk_str: str,
    context: str,
    client: Any,
) -> bytes:
    """Decrypt *edk_str* using Vault Transit and return the plaintext DEK.

    Raises KeyProviderError on any Vault or network error.

    Go equivalent: decryptKey() in key_provider.go
    """
    data: dict[str, Any] = {"ciphertext": edk_str}
    if context:
        data["context"] = context

    try:
        resp = client.write(f"{backend}/decrypt/{key_name}", **data)
    except hvac.exceptions.InvalidPath:
        raise KeyProviderError(f"key not found: {key_name}") from None
    except hvac.exceptions.Unauthorized:
        raise KeyProviderError(
            "unauthorized: check Vault token or auth method"
        ) from None
    except hvac.exceptions.Forbidden:
        raise KeyProviderError(
            f"forbidden: token lacks decrypt access to {backend}/decrypt/{key_name}"
        ) from None
    except hvac.exceptions.RateLimitExceeded as exc:
        raise KeyProviderError(f"Vault rate limit exceeded: {exc}") from exc
    except hvac.exceptions.VaultDown as exc:
        raise KeyProviderError(f"Vault is unavailable: {exc}") from exc
    except hvac.exceptions.InternalServerError as exc:
        raise KeyProviderError(f"Vault internal server error: {exc}") from exc
    except hvac.exceptions.VaultError as exc:
        raise KeyProviderError(f"Vault error: {exc}") from exc
    except Exception as exc:
        raise KeyProviderError(f"error decrypting key: {exc}") from exc

    if resp is None:
        raise KeyProviderError("got nil response from transit")

    plaintext = resp.get("data", {}).get("plaintext")
    if plaintext is None:
        raise KeyProviderError("missing plaintext in response")

    try:
        dek = base64.b64decode(plaintext, validate=True)
    except Exception as exc:
        raise KeyProviderError(f"error decoding dek: {exc}") from exc

    return dek


# ── Shared config validation ───────────────────────────────────────────────────
# Go equivalent: checkCommonConfig in key_provider.go


def _check_common_config(config: ProviderConfig) -> None:
    """Validate the fields that are common to both concrete key providers.

    Raises ValueError with exact Go-parity messages on any invalid field.
    Also verifies the key exists in Vault and, when a non-zero KeyVersion is
    requested, that the version is present in the key's version map.

    Go: checkCommonConfig(config ProviderConfig) error
    """
    if config.client is None:
        raise ValueError("missing client")

    if config.cache_size < 0:
        raise ValueError("cache size must not be negative")

    if config.backend == "":
        raise ValueError("missing backend")

    if config.key_name == "":
        raise ValueError("missing key name")

    if config.key_bits != 0 and config.key_bits not in (128, 256, 512):
        raise ValueError("invalid key size: must be 128, 256, or 512")

    # Read the key metadata from Vault to confirm it exists.
    # Go: config.Client.Logical().Read(fmt.Sprintf("%s/keys/%s", backend, keyName))
    try:
        resp = config.client.read(f"{config.backend}/keys/{config.key_name}")
    except hvac.exceptions.InvalidPath:
        raise ValueError("key not found") from None
    except hvac.exceptions.Unauthorized:
        raise ValueError("unauthorized: check Vault token or auth method") from None
    except hvac.exceptions.Forbidden:
        raise ValueError(
            f"forbidden: token lacks read access to {config.backend}/keys/{config.key_name}"
        ) from None
    except hvac.exceptions.RateLimitExceeded as exc:
        raise ValueError(f"Vault rate limit exceeded: {exc}") from exc
    except hvac.exceptions.VaultDown as exc:
        raise ValueError(f"Vault is unavailable: {exc}") from exc
    except hvac.exceptions.InternalServerError as exc:
        raise ValueError(f"Vault internal server error: {exc}") from exc
    except hvac.exceptions.VaultError as exc:
        raise ValueError(f"Vault error: {exc}") from exc
    except Exception as exc:
        raise ValueError(f"error reading key: {exc}") from exc

    if resp is None:
        raise ValueError("key not found")

    if config.key_version > 0:
        data = resp.get("data") or {}
        if "keys" not in data:
            raise ValueError("keys not found in response")
        if str(config.key_version) not in data["keys"]:
            raise ValueError(
                f"invalid key version {config.key_version} for key {config.key_name}"
            )
