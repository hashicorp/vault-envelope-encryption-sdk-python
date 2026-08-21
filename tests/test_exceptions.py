# Copyright IBM Corp. 2025, 2026
# SPDX-License-Identifier: MPL-2.0

"""Tests for vault_envelope.exceptions — inheritance chain and raise behaviour."""

import pytest

from vault_envelope.exceptions import (
    DecryptionError,
    EncryptionError,
    EnvelopeError,
    HeaderParseError,
    InvalidMagicError,
    KeyProviderError,
)


def test_all_inherit_from_envelope_error() -> None:
    for cls in (
        InvalidMagicError,
        HeaderParseError,
        DecryptionError,
        EncryptionError,
        KeyProviderError,
    ):
        assert issubclass(cls, EnvelopeError), (
            f"{cls.__name__} must subclass EnvelopeError"
        )


def test_envelope_error_inherits_exception() -> None:
    assert issubclass(EnvelopeError, Exception)


@pytest.mark.parametrize(
    "cls",
    [
        EnvelopeError,
        InvalidMagicError,
        HeaderParseError,
        DecryptionError,
        EncryptionError,
        KeyProviderError,
    ],
)
def test_each_error_is_raiseable_with_message(cls: type) -> None:
    msg = f"test {cls.__name__}"
    with pytest.raises(cls, match=msg):
        raise cls(msg)


def test_catch_subclass_as_envelope_error() -> None:
    with pytest.raises(EnvelopeError):
        raise InvalidMagicError("bad magic")
