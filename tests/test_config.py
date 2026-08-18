# Copyright IBM Corp. 2025, 2026
# SPDX-License-Identifier: MPL-2.0

"""
Placeholder tests that verify the package can be imported and basic
Python built-ins behave as expected.  These run without any external
services (no Vault, no network) and are here to keep CI green while
the full SDK implementation is being built out.
"""


def test_package_importable() -> None:
    """The vault_envelope package must be importable without errors."""
    import vault_envelope  # noqa: F401


def test_true_is_true() -> None:
    """Sanity check: the test runner itself is working."""
    assert True