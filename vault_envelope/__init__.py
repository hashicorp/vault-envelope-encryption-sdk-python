# Copyright IBM Corp. 2026
# SPDX-License-Identifier: MPL-2.0

"""vault_envelope — Python SDK for Vault envelope encryption.

Re-exports the full public API so callers can import everything from a single
location::

    from vault_envelope import new_encrypting_writer, new_decrypting_reader
    from vault_envelope import KeyProvider, KeyPair, ProviderConfig
    from vault_envelope import TransitKeyProvider, ScheduledKeyProvider
    from vault_envelope import EnvelopeError, DecryptionError

The concrete Vault-backed providers (TransitKeyProvider, ScheduledKeyProvider)
require the ``vault`` optional extras::

    pip install pytfe[vault]

A module-level logger is created here but no handlers are attached — library
convention requires callers to configure logging.
"""

import logging

# Wire-format constants (most callers only need MAGIC and VERSION)
from vault_envelope._constants import (
    ALGORITHM_NAME,
    DEFAULT_CIPHERTEXT_SEGMENT_SIZE,
    DEFAULT_HKDF_ALGO,
    MAGIC,
    VERSION,
)

# Concrete Vault-backed providers — require the ``vault`` optional extras.
# Guard the import so that ``import vault_envelope`` succeeds even without hvac/cachetools,
# but accessing TransitKeyProvider / ScheduledKeyProvider raises a clear ImportError.
try:
    from vault_envelope._scheduled_key_provider import ScheduledKeyProvider
    from vault_envelope._transit_key_provider import TransitKeyProvider
except ImportError as _vault_import_err:  # pragma: no cover
    _msg = (
        "TransitKeyProvider and ScheduledKeyProvider require the 'vault' extras.\n"
        "Install them with:  pip install pytfe[vault]\n"
        f"Missing dependency: {_vault_import_err}"
    )

    class TransitKeyProvider:  # type: ignore[no-redef]
        def __init__(self, *a: object, **kw: object) -> None:
            raise ImportError(_msg)

    class ScheduledKeyProvider:  # type: ignore[no-redef]
        def __init__(self, *a: object, **kw: object) -> None:
            raise ImportError(_msg)


# Core streaming API
from vault_envelope.encryption import (
    EncryptingWriter,
    new_decrypting_reader,
    new_encrypting_writer,
)

# Public exception hierarchy
from vault_envelope.exceptions import (
    DecryptionError,
    EncryptionError,
    EnvelopeError,
    HeaderParseError,
    InvalidMagicError,
    KeyProviderError,
)

# Header helpers
from vault_envelope.header import header_to_map, new_header, read_header, write_preamble

# Key provider ABC and data types
from vault_envelope.key_provider import KeyPair, KeyProvider, ProviderConfig

# SDK-wide logger — callers attach handlers; the library itself never does.
logger: logging.Logger = logging.getLogger("vault_envelope")

__all__ = [
    # Streaming API
    "new_encrypting_writer",
    "new_decrypting_reader",
    "EncryptingWriter",
    # Header
    "new_header",
    "read_header",
    "write_preamble",
    "header_to_map",
    # Key provider ABC and data types
    "KeyProvider",
    "KeyPair",
    "ProviderConfig",
    # Concrete Vault-backed providers
    "TransitKeyProvider",
    "ScheduledKeyProvider",
    # Exceptions
    "EnvelopeError",
    "InvalidMagicError",
    "HeaderParseError",
    "DecryptionError",
    "EncryptionError",
    "KeyProviderError",
    # Constants
    "MAGIC",
    "VERSION",
    "ALGORITHM_NAME",
    "DEFAULT_HKDF_ALGO",
    "DEFAULT_CIPHERTEXT_SEGMENT_SIZE",
]
