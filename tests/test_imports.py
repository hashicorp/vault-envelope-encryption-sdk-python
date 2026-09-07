# Copyright IBM Corp. 2025, 2026
# SPDX-License-Identifier: MPL-2.0

"""Tests that verify every public symbol is importable from the package root."""

import logging


def test_streaming_api_importable() -> None:
    from vault_envelope import (
        EncryptingWriter,
        new_decrypting_reader,
        new_encrypting_writer,
    )

    assert callable(new_encrypting_writer)
    assert callable(new_decrypting_reader)
    assert EncryptingWriter is not None


def test_header_api_importable() -> None:
    from vault_envelope import header_to_map, new_header, read_header, write_preamble

    assert callable(new_header)
    assert callable(read_header)
    assert callable(write_preamble)
    assert callable(header_to_map)


def test_key_provider_types_importable() -> None:
    from vault_envelope import (
        KeyPair,
        KeyProvider,
        ProviderConfig,
        ScheduledKeyProvider,
        TransitKeyProvider,
    )

    assert KeyProvider is not None
    assert KeyPair is not None
    assert ProviderConfig is not None
    assert TransitKeyProvider is not None
    assert ScheduledKeyProvider is not None


def test_exceptions_importable() -> None:
    from vault_envelope import (
        DecryptionError,
        EncryptionError,
        EnvelopeError,
        HeaderParseError,
        InvalidMagicError,
        KeyProviderError,
    )

    for cls in (
        EnvelopeError,
        InvalidMagicError,
        HeaderParseError,
        DecryptionError,
        EncryptionError,
        KeyProviderError,
    ):
        assert issubclass(cls, Exception)


def test_constants_importable() -> None:
    from vault_envelope import ALGORITHM_NAME, MAGIC, VERSION

    assert MAGIC == b"VEE\xe2\x9c\x89"
    assert VERSION == 1
    assert ALGORITHM_NAME == "OAE2-AES256-GCM96-HKDF"


def test_logger_is_registered() -> None:
    import vault_envelope

    assert hasattr(vault_envelope, "logger")
    assert isinstance(vault_envelope.logger, logging.Logger)
    assert vault_envelope.logger.name == "vault_envelope"
    # Libraries must not attach handlers
    assert len(vault_envelope.logger.handlers) == 0


def test_all_exports_present() -> None:
    import vault_envelope

    expected = {
        "new_encrypting_writer",
        "new_decrypting_reader",
        "EncryptingWriter",
        "new_header",
        "read_header",
        "write_preamble",
        "header_to_map",
        "KeyProvider",
        "KeyPair",
        "ProviderConfig",
        "TransitKeyProvider",
        "ScheduledKeyProvider",
        "EnvelopeError",
        "InvalidMagicError",
        "HeaderParseError",
        "DecryptionError",
        "EncryptionError",
        "KeyProviderError",
        "MAGIC",
        "VERSION",
        "ALGORITHM_NAME",
    }
    missing = expected - set(vault_envelope.__all__)
    assert not missing, f"Missing from __all__: {missing}"
