# Copyright IBM Corp. 2025, 2026
# SPDX-License-Identifier: MPL-2.0

"""ScheduledKeyProvider — time-windowed, pre-generated key provider.

Python port of scheduled_key_provider.go.  All data keys are generated at
construction time for a configurable date window (past N days to future M days).
Each key is associated with a fixed time-slot determined by DailyKeyInterval.

get_key_pair() returns the key for the current UTC time slot without contacting
Vault.  decrypt_data_key() resolves via the in-memory edk_map first, then an
optional LRU cache, then falls back to a live Vault decrypt call.
"""

from __future__ import annotations

import base64
import datetime
import logging
import threading
from typing import Any, cast

import cachetools
import hvac.exceptions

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


class ScheduledKeyProvider(KeyProvider):
    """KeyProvider that pre-generates a window of time-bound data keys.

    Keys are fetched from Vault's ``derivedkeys/plaintext`` endpoint at
    construction time and kept in memory for the lifetime of the provider.

    Go equivalent: scheduledKeyProvider / NewScheduledKeyProvider
    """

    def __init__(self, config: ProviderConfig) -> None:
        """Create a ScheduledKeyProvider from *config*.

        Raises ValueError (with Go-parity messages) for invalid config fields.
        Contacts Vault once per day in the configured window during construction.
        """
        _check_common_config(config)

        if config.days_past < 0:
            raise ValueError("DaysPast cannot be negative")

        if config.days_future < 0:
            raise ValueError("DaysFuture cannot be negative")

        if config.daily_key_interval <= datetime.timedelta(0):
            raise ValueError("DailyKeyInterval must be positive")

        self._client: Any = config.client
        self._key_name: str = config.key_name
        self._key_version: int = config.key_version
        self._backend: str = config.backend
        self._interval: datetime.timedelta = config.daily_key_interval

        # Base64-encode context once at construction time (matches Go behaviour).
        self._context: str = (
            base64.b64encode(config.context).decode() if config.context else ""
        )

        # keys: date-string → list of KeyPair, one slot per interval per day.
        self._keys: dict[str, list[KeyPair | None]] = {}
        # edk_map: EDK ciphertext string → KeyPair for O(1) in-window lookup.
        self._edk_map: dict[str, KeyPair] = {}

        # LRU cache for EDKs outside the pre-generated window.
        self._cache: cachetools.LRUCache[str, bytes] | None = None
        self._cache_lock: threading.Lock = threading.Lock()
        if config.cache_size > 0:
            self._cache = cachetools.LRUCache(maxsize=config.cache_size)

        # Pre-generate all keys for the date window.
        # UTC time so workloads in different time zones still align.
        # Go: keysPerDay := 24 * time.Hour / config.DailyKeyInterval
        keys_per_day: int = int(
            datetime.timedelta(hours=24) / config.daily_key_interval
        )

        now = datetime.datetime.now(datetime.timezone.utc)
        start_date = (now - datetime.timedelta(days=config.days_past)).date()
        end_date = (now + datetime.timedelta(days=config.days_future)).date()

        current = start_date
        while current <= end_date:
            date_str = current.strftime("%Y-%m-%d")
            self._fetch_keys_for_date(date_str, keys_per_day, config)
            current += datetime.timedelta(days=1)

    def _fetch_keys_for_date(
        self,
        date_str: str,
        keys_per_day: int,
        config: ProviderConfig,
    ) -> None:
        """Call Vault's derivedkeys endpoint for a single date and store results.

        Go: the inner for-loop body of NewScheduledKeyProvider iterating over
        the date window, calling
        ``{backend}/derivedkeys/plaintext/{keyName}`` with salt=date.
        """
        data: dict[str, Any] = {
            "salt": date_str,
            "key_index_from": 0,
            "key_index_to": keys_per_day,
            "key_version": config.key_version,
        }
        if self._context:
            data["context"] = self._context
        if config.key_bits:
            data["key_bits"] = config.key_bits

        try:
            resp = self._client.write(
                f"{self._backend}/derivedkeys/plaintext/{self._key_name}", **data
            )
        except hvac.exceptions.Unauthorized:
            raise KeyProviderError(
                "unauthorized: check Vault token or auth method"
            ) from None
        except hvac.exceptions.Forbidden:
            raise KeyProviderError(
                f"forbidden: token lacks access to "
                f"{self._backend}/derivedkeys/plaintext/{self._key_name}"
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
            raise KeyProviderError(f"error fetching deriving keys: {exc}") from exc

        if resp is None:
            raise KeyProviderError("got nil response from transit")

        resp_data: dict[str, Any] = resp.get("data", {})

        # Initialise slot list; Go: make([]*KeyPair, keysPerDay)
        slots: list[KeyPair | None] = [None] * keys_per_day

        for k, v in resp_data.items():
            try:
                key_index = int(k)
            except ValueError:
                continue  # skip non-integer keys (e.g. Vault metadata)

            if key_index < 0 or key_index >= keys_per_day:
                raise KeyProviderError(
                    f"Vault returned key_index {key_index} which is out of range "
                    f"for keys_per_day={keys_per_day}"
                )

            if not isinstance(v, dict):
                raise KeyProviderError(
                    f"got unexpected type {type(v).__name__} from response data"
                )

            edk_str: str = v.get("ciphertext", "")
            if not edk_str:
                raise KeyProviderError("response did not include EDK")

            plaintext_b64: str = v.get("plaintext", "")
            if not plaintext_b64:
                raise KeyProviderError("response did not include DEK")

            version, edk_bytes = _parse_edk_ciphertext(edk_str)

            try:
                dek_bytes = base64.b64decode(plaintext_b64, validate=True)
            except Exception as exc:
                raise KeyProviderError(f"error base64 decoding dek: {exc}") from exc

            kp = KeyPair(key_version=version, edk=edk_bytes, dek=dek_bytes)
            slots[key_index] = kp
            self._edk_map[edk_str] = kp

        self._keys[date_str] = slots

    # ── KeyProvider interface ─────────────────────────────────────────────────

    def get_key_pair(self) -> KeyPair:
        """Return the KeyPair for the current UTC time slot.

        Subsequent calls within the same interval return the same key.

        Go: scheduledKeyProvider.GetKeyPair()
        """
        now = datetime.datetime.now(datetime.timezone.utc)
        date_str = now.strftime("%Y-%m-%d")

        today_keys = self._keys.get(date_str)
        if today_keys is None:
            raise KeyProviderError("no keys configured for the current date")

        # Elapsed time since UTC midnight.
        # Go: now.Sub(time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location()))
        midnight = now.replace(hour=0, minute=0, second=0, microsecond=0)
        elapsed = now - midnight
        key_index = int(elapsed / self._interval)

        if key_index < 0 or key_index >= len(today_keys):
            raise KeyProviderError(f"key index {key_index} out of range")

        kp = today_keys[key_index]
        if kp is None:
            raise KeyProviderError(f"key not initialized for slot {key_index}")

        return kp

    def decrypt_data_key(self, edk: str) -> bytes:
        """Decrypt *edk* and return the plaintext DEK.

        Resolution order (mirrors Go exactly):
        1. In-memory edk_map (in-window keys, no Vault call needed).
        2. LRU cache (previously decrypted out-of-window EDKs).
        3. Vault Transit decrypt endpoint (stores result in cache if enabled).

        Go: scheduledKeyProvider.DecryptDataKey()
        """
        # 1. In-window lookup.
        kp = self._edk_map.get(edk)
        if kp is not None:
            return kp.dek

        # 2. LRU cache lookup.
        if self._cache is not None:
            with self._cache_lock:
                cached = cast(bytes | None, self._cache.get(edk))
            if cached is not None:
                return cached

        # 3. Vault fallback.
        dek: bytes = _decrypt_key(
            self._backend, self._key_name, edk, self._context, self._client
        )

        if self._cache is not None:
            with self._cache_lock:
                self._cache[edk] = dek

        return dek

    def get_key_data(self) -> KeyData:
        """Return key metadata for embedding in the encryption header.

        Namespace is always included (even when empty), matching the Go SDK's
        scheduledKeyProvider.GetKeyData() which unconditionally sets Namespace.

        Note: transitKeyProvider.GetKeyData() differs — it only sets Namespace
        when non-empty.  This asymmetry is preserved from the Go source.

        Go: scheduledKeyProvider.GetKeyData()
        """
        namespace: str = getattr(self._client, "namespace", "") or ""

        return KeyData(
            key_name=self._key_name,
            mount_path=self._backend,
            key_version=self._key_version,
            namespace=namespace,
        )

    # ── Test helper ──────────────────────────────────────────────────────────

    def _key_count(self) -> int:
        """Return the total number of pre-generated key slots.

        Used only in tests to verify key-window arithmetic.
        Go: scheduledKeyProvider.keyCount()
        """
        return sum(sum(1 for kp in v if kp is not None) for v in self._keys.values())
