# Copyright IBM Corp. 2025, 2026
# SPDX-License-Identifier: MPL-2.0

"""SDK-specific exception hierarchy.

All public exceptions inherit from EnvelopeError so callers can catch either
a specific subclass or the whole SDK family with a single except clause.
"""


class EnvelopeError(Exception):
    """Base class for all vault-envelope SDK errors."""


class InvalidMagicError(EnvelopeError):
    """Raised when the magic bytes at the start of a stream are wrong or missing.

    Go equivalent: 'invalid envelope encryption magic value'
    """


class HeaderParseError(EnvelopeError):
    """Raised when the protobuf header cannot be read or unmarshalled.

    Go equivalent: 'error reading preamble', 'error unmarshalling header'
    """


class DecryptionError(EnvelopeError):
    """Raised when AEAD tag verification fails during decryption.

    Go equivalent: errors propagated from tink's DecryptingReader.
    """


class EncryptionError(EnvelopeError):
    """Raised when encryption cannot be set up (nil provider, nil dest, etc.).

    Go equivalent: 'key provider was nil', 'writer was nil', 'error creating aead'
    """


class KeyProviderError(EnvelopeError):
    """Raised when a KeyProvider fails to fetch or decrypt a key.

    Go equivalent: 'error getting key pair', 'error decrypting key'
    Used by TransitKeyProvider and ScheduledKeyProvider (PR 3).
    """
