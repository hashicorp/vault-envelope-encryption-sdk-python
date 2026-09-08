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
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    import hvac  # noqa: F401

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
    Fields that require a Vault client are typed as Any; the concrete providers
    in PR 3 will annotate them as hvac.Client.
    """

    # A Vault API client authenticated to Vault (hvac.Client in PR 3).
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

    try:
        ciphertext = base64.b64decode(parts[2])
    except Exception as exc:
        raise KeyProviderError(f"error decoding ciphertext: {exc}") from exc

    return version, ciphertext


def _to_transit_ciphertext(version: int, ciphertext: bytes) -> str:
    """Encode a (version, raw_bytes) pair as a Vault Transit ciphertext string.

    Go: fmt.Sprintf("vault:v%d:%s", version, base64.StdEncoding.EncodeToString(ciphertext))
    """
    return f"vault:v{version}:{base64.b64encode(ciphertext).decode()}"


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
    import hvac.exceptions

    try:
        resp = config.client.read(f"{config.backend}/keys/{config.key_name}")
    except hvac.exceptions.InvalidPath:
        raise ValueError(f"key not found: {config.key_name}") from None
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
        raise ValueError(f"key not found: {config.key_name}")

    if config.key_version > 0:
        data = resp.get("data") or {}
        if "keys" not in data:
            raise ValueError("keys not found in response")
        if str(config.key_version) not in data["keys"]:
            raise ValueError(
                f"invalid key version {config.key_version} for key {config.key_name}"
            )
