# Copyright IBM Corp. 2025, 2026
# SPDX-License-Identifier: MPL-2.0

"""TransitKeyProvider — Vault Transit-backed key provider.

Python port of transit_key_provider.go.  Each call to get_key_pair() requests
a fresh plaintext data key from Vault's Transit secrets engine and returns
it together with its encrypted form (EDK).  Decryption of EDKs can optionally
be cached in an in-process LRU cache to avoid round-trips on repeated reads.

Requires the ``vault`` optional extras::

    pip install pytfe[vault]
"""

from __future__ import annotations

import base64
import logging
import threading
from typing import Any, cast

import cachetools

from vault_envelope._proto.envelope_encryption_pb2 import KeyData
from vault_envelope.exceptions import KeyProviderError
from vault_envelope.key_provider import (
    KeyPair,
    KeyProvider,
    ProviderConfig,
    _check_common_config,
    _decrypt_key,
    _parse_edk_ciphertext,
)

logger = logging.getLogger(__name__)


class TransitKeyProvider(KeyProvider):
    """KeyProvider backed by Vault Transit's plaintext datakeys endpoint.

    Each call to get_key_pair() calls the batch datakeys endpoint with
    count=1 and returns a freshly generated DEK/EDK pair.

    Go equivalent: transitKeyProvider / NewTransitKeyProvider
    """

    def __init__(self, config: ProviderConfig) -> None:
        """Create a TransitKeyProvider from *config*.

        Raises ValueError (with Go-parity messages) for invalid config fields
        or when the configured key does not exist in Vault.
        """
        _check_common_config(config)

        self._client: Any = config.client
        self._key_name: str = config.key_name
        self._backend: str = config.backend
        self._key_bits: int = config.key_bits
        self._key_version: int = config.key_version

        # Base64-encode context once at construction time (matches Go behaviour).
        self._context: str = (
            base64.b64encode(config.context).decode() if config.context else ""
        )

        # LRU cache for decrypted DEKs — None means caching is disabled.
        self._cache: cachetools.LRUCache[str, bytes] | None = None
        self._cache_lock: threading.Lock = threading.Lock()
        if config.cache_size > 0:
            self._cache = cachetools.LRUCache(maxsize=config.cache_size)

    # ── KeyProvider interface ─────────────────────────────────────────────────

    def get_key_pair(self) -> KeyPair:
        """Generate a new DEK/EDK pair via the Vault Transit datakeys endpoint.

        Each call produces a distinct key regardless of caching settings.

        Go: transitKeyProvider.GetKeyPair()
        """
        data: dict[str, Any] = {
            "key_version": self._key_version,
            "count": 1,
        }
        if self._key_bits:
            data["bits"] = self._key_bits
        if self._context:
            data["context"] = self._context

        import hvac.exceptions

        try:
            resp = self._client.write(
                f"{self._backend}/datakeys/plaintext/{self._key_name}", **data
            )
        except hvac.exceptions.Unauthorized:
            raise KeyProviderError(
                "unauthorized: check Vault token or auth method"
            ) from None
        except hvac.exceptions.Forbidden:
            raise KeyProviderError(
                f"forbidden: token lacks access to "
                f"{self._backend}/datakeys/plaintext/{self._key_name}"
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
            raise KeyProviderError(f"error generating data key: {exc}") from exc

        if resp is None:
            raise KeyProviderError("got nil response from transit")

        key_pairs = resp.get("data", {}).get("key_pairs")
        if key_pairs is None:
            raise KeyProviderError("missing key_pairs in response")
        if not isinstance(key_pairs, list) or len(key_pairs) == 0:
            raise KeyProviderError("key_pairs is empty")

        kp_data = key_pairs[0]
        if not isinstance(kp_data, dict):
            raise KeyProviderError(
                f"unexpected type {type(kp_data).__name__} from response data"
            )

        ciphertext = kp_data.get("ciphertext")
        plaintext = kp_data.get("plaintext")
        if ciphertext is None:
            raise KeyProviderError("missing ciphertext in response")
        if plaintext is None:
            raise KeyProviderError("missing plaintext in response")

        try:
            dek_bytes = base64.b64decode(plaintext, validate=True)
        except Exception as exc:
            raise KeyProviderError(f"error decoding plaintext: {exc}") from exc

        version, edk_bytes = _parse_edk_ciphertext(ciphertext)

        logger.debug(
            "get_key_pair: key=%s backend=%s version=%d",
            self._key_name,
            self._backend,
            version,
        )
        return KeyPair(key_version=version, edk=edk_bytes, dek=dek_bytes)

    def decrypt_data_key(self, edk: str) -> bytes:
        """Decrypt *edk* and return the plaintext DEK.

        Cache hit: returns immediately without calling Vault.
        Cache miss: decrypts via Vault then stores the result.

        Go: transitKeyProvider.DecryptDataKey()
        """
        if self._cache is not None:
            with self._cache_lock:
                cached = cast(bytes | None, self._cache.get(edk))
            if cached is not None:
                return cached

        dek: bytes = _decrypt_key(
            self._backend, self._key_name, edk, self._context, self._client
        )

        if self._cache is not None:
            with self._cache_lock:
                self._cache[edk] = dek

        return dek

    def get_key_data(self) -> KeyData:
        """Return key metadata for embedding in the encryption header.

        Namespace is set only when the Vault client has one configured (non-empty).
        This mirrors Go's transitKeyProvider.GetKeyData() which only sets
        ``kd.Namespace = &namespace`` when namespace != "".

        In proto3 an unset string field is wire-identical to an empty string, so
        omitting it here is equivalent to Go's behaviour for empty-namespace callers.

        Go: transitKeyProvider.GetKeyData()
        """
        namespace: str = self._client.namespace or ""

        kd = KeyData(
            key_name=self._key_name,
            mount_path=self._backend,
            key_version=self._key_version,
        )
        if namespace:
            kd.namespace = namespace
        return kd
