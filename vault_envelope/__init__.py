# Copyright IBM Corp. 2026
# SPDX-License-Identifier: MPL-2.0

"""vault_envelope — Python SDK for Vault envelope encryption.

Re-exports the full public API so callers can import everything from a single
location::

    from vault_envelope import new_encrypting_stream, new_decrypting_stream
    from vault_envelope import KeyProvider, KeyPair, ProviderConfig
    from vault_envelope import TransitKeyProvider, ScheduledKeyProvider
    from vault_envelope import EnvelopeError, DecryptionError

A module-level logger is created here but no handlers are attached — library
convention requires callers to configure logging.
"""

import logging
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _dist_version

# Wire-format constants (most callers only need MAGIC and VERSION)
from vault_envelope._constants import (
    ALGORITHM_NAME,
    DEFAULT_CIPHERTEXT_SEGMENT_SIZE,
    DEFAULT_HKDF_ALGO,
    MAGIC,
    VERSION,
)

# Concrete Vault-backed providers
from vault_envelope._scheduled_key_provider import ScheduledKeyProvider

# Core streaming API — canonical names (PR 5)
from vault_envelope._streams import (
    EncryptingStream,
    new_decrypting_stream,
    new_encrypting_stream,
)
from vault_envelope._transit_key_provider import TransitKeyProvider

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

# Backward-compatible aliases — old names kept so existing callers are not broken
EncryptingWriter = EncryptingStream
new_encrypting_writer = new_encrypting_stream
new_decrypting_reader = new_decrypting_stream

# Read from the installed package metadata, so it cannot drift from pyproject.toml.
# The fallback is only reached when running from a source tree that is not installed.
try:
    __version__: str = _dist_version("vault-envelope-encryption-sdk")
except PackageNotFoundError:  # pragma: no cover
    __version__ = "0+unknown"

# SDK-wide logger — callers attach handlers; the library itself never does.
logger: logging.Logger = logging.getLogger("vault_envelope")

__all__ = [
    "__version__",
    # Streaming API — canonical names
    "new_encrypting_stream",
    "new_decrypting_stream",
    "EncryptingStream",
    # Streaming API — backward-compatible aliases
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
