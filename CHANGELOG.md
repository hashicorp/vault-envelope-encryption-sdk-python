# Changelog

All notable changes to this project will be documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

_(nothing yet)_

---

## [0.1.1] — 2026-12-15

### Changed

- Renamed the distribution from `pytfe` to `vault-envelope-encryption-sdk`.
  The import name `vault_envelope` is unchanged, so no code changes are needed.
  Install from the Git tag, or from a registry by the new name.

### Added

- `vault_envelope.__version__`, read from the installed package metadata.
- `make security` target (bandit and pip-audit), run in CI.
- Tag-triggered release workflow that builds, tests and attaches the wheel and
  sdist to a GitHub Release.
- Python 3.13 added to the CI test matrix.

---

## [0.1.0] — 2026-07-01

### Added

- Initial GA release of the Python SDK for Vault envelope encryption.
- `TransitKeyProvider` — generates and encrypts data keys via Vault Transit
  `datakeys` endpoint; optional LRU cache for decrypted DEKs.
- `ScheduledKeyProvider` — pre-generates a configurable window of time-bound
  data keys at construction time via Vault Transit `derivedkeys` endpoint.
- `new_encrypting_stream` — streaming AES-256-GCM-HKDF encryption with
  context-manager support; writes SDK preamble (magic + protobuf header)
  followed by tink ciphertext.
- `new_decrypting_stream` — streaming decryption; returns `(stream, header)`
  tuple for metadata inspection without a separate channel.
- `ProviderConfig` dataclass — unified configuration for both key providers.
- `KeyProvider` abstract base class — interface for custom provider
  implementations.
- `EnvelopeError` exception hierarchy — `InvalidMagicError`, `HeaderParseError`,
  `EncryptionError`, `DecryptionError`, `KeyProviderError`.
- Wire-format constants exported at package level: `MAGIC`, `VERSION`,
  `ALGORITHM_NAME`, `DEFAULT_HKDF_ALGO`, `DEFAULT_CIPHERTEXT_SEGMENT_SIZE`.
- Byte-compatible with the Go SDK — blobs encrypted by either SDK can be
  decrypted by the other.
- Full type annotations; passes `mypy --strict`.
- Python 3.12 and 3.13 supported.
