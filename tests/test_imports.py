# Copyright IBM Corp. 2026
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


def test_stream_api_importable() -> None:
    from vault_envelope import (
        EncryptingStream,
        new_decrypting_stream,
        new_encrypting_stream,
    )

    assert callable(new_encrypting_stream)
    assert callable(new_decrypting_stream)
    assert EncryptingStream is not None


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
        # Canonical stream names (PR 5)
        "new_encrypting_stream",
        "new_decrypting_stream",
        "EncryptingStream",
        # Backward-compat aliases
        "new_encrypting_writer",
        "new_decrypting_reader",
        "EncryptingWriter",
        # Header
        "new_header",
        "read_header",
        "write_preamble",
        "header_to_map",
        # Key provider
        "KeyProvider",
        "KeyPair",
        "ProviderConfig",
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
    }
    missing = expected - set(vault_envelope.__all__)
    assert not missing, f"Missing from __all__: {missing}"


def test_version_matches_pyproject() -> None:
    import tomllib
    from pathlib import Path

    import vault_envelope

    pyproject = Path(__file__).resolve().parent.parent / "pyproject.toml"
    expected = tomllib.loads(pyproject.read_text())["project"]["version"]

    assert vault_envelope.__version__ == expected
    assert "__version__" in vault_envelope.__all__
