# Vault Envelope Encryption SDK for Python

[![Build](https://github.com/hashicorp/vault-envelope-encryption-sdk-python/actions/workflows/build.yml/badge.svg)](https://github.com/hashicorp/vault-envelope-encryption-sdk-python/actions/workflows/build.yml)

Python SDK for using Vault Transit keys for large file encryption. Blobs
produced by this SDK are byte-compatible with the
[Go SDK](https://github.com/hashicorp/vault-envelope-encryption-sdk) (`v0.1.2`).

## Requirements

- **Vault Enterprise** with the Transit secrets engine enabled
- An **AES key** available in Transit for data key encryption
- **Python 3.12 or later**

## Installation

Install directly from a tagged GitHub release:

```bash
pip install git+https://github.com/hashicorp/vault-envelope-encryption-sdk-python.git@v0.1.0
```

To install a specific later version replace `v0.1.0` with the desired tag, for
example `@v0.1.1`.

See [CHANGELOG.md](CHANGELOG.md) for the full release history.

## Vault Setup

> Skip this section if your Vault admin has already provisioned the Transit
> secrets engine and keys for you.

Before using the SDK, ensure the Transit secrets engine is enabled and a key
exists in Vault:

```bash
# Enable the Transit secrets engine (if not already enabled)
vault secrets enable transit

# Create a Transit key for TransitKeyProvider
vault write -f transit/keys/my-aes-key

# For ScheduledKeyProvider on Vault 2.0+, enable key derivation
vault write transit/keys/my-derived-key derived=true convergent_encryption=true
```

## Vault Permissions

The authenticated `hvac.Client` must have a Vault policy granting the following
capabilities on the Transit mount (default mount path: `transit`):

```hcl
path "transit/keys/<key-name>" {
  capabilities = ["read"]
}
path "transit/datakeys/plaintext/<key-name>" {
  capabilities = ["update"]
}
path "transit/decrypt/<key-name>" {
  capabilities = ["update"]
}
```

For `ScheduledKeyProvider` also add:

```hcl
path "transit/derivedkeys/plaintext/<key-name>" {
  capabilities = ["update"]
}
```

## Quickstart

```python
import io
import hvac
from vault_envelope import TransitKeyProvider, ProviderConfig
from vault_envelope import new_encrypting_stream, new_decrypting_stream

# 1. Authenticate to Vault — use any hvac auth method your environment supports:
#    token, AppRole, Kubernetes, AWS IAM, etc.
#    See: https://hvac.readthedocs.io/en/stable/usage/auth_methods/index.html
client = hvac.Client(url="https://vault.example.com", token="s.your-token")

# 2. Create a key provider
kp = TransitKeyProvider(ProviderConfig(
    client=client,
    key_name="my-aes-key",
    backend="transit",
    cache_size=128,
))

# 3. Encrypt
plaintext = b"Hello, Vault!"
ciphertext_buf = io.BytesIO()

with new_encrypting_stream(kp, ciphertext_buf) as stream:
    stream.write(plaintext)

ciphertext = ciphertext_buf.getvalue()

# 4. Decrypt
decrypting_stream, header = new_decrypting_stream(kp, io.BytesIO(ciphertext))
recovered = decrypting_stream.read()

assert recovered == plaintext
```

## Key Management

The `KeyProvider` interface manages keys for envelope encryption.
`get_key_pair()` returns a `KeyPair` containing a plaintext data key (DEK) and
its Vault Transit encryption (EDK). `decrypt_data_key()` takes an EDK and
returns the plaintext DEK.

Each `KeyProvider` must be configured with an authenticated `hvac.Client`
that has permission to read Transit keys and to encrypt and decrypt with them.

### `TransitKeyProvider`

`TransitKeyProvider` uses the Transit secrets engine's `datakeys` endpoint to
generate and encrypt data keys. Each call to `get_key_pair()` generates a new
DEK. The EDK is stored in the ciphertext header and can be decrypted by
`decrypt_data_key()`.

```python
from vault_envelope import TransitKeyProvider, ProviderConfig

kp = TransitKeyProvider(ProviderConfig(
    client=client,       # authenticated hvac.Client
    key_name="my-key",   # Transit key name
    backend="transit",   # Transit mount path
    cache_size=128,      # LRU cache for decrypted DEKs (0 = disabled)
    key_version=0,       # 0 = latest key version
))
```

### `ScheduledKeyProvider`

`ScheduledKeyProvider` pre-generates a window of time-bound data keys at
construction time using the Transit `derivedkeys` endpoint. All keys are
generated once and held in memory. `get_key_pair()` returns the key for the
current UTC time slot without contacting Vault again.

The `days_past`, `days_future`, and `daily_key_interval` parameters control
how many keys are generated. For example, `days_past=1`, `days_future=1`, and
`daily_key_interval=timedelta(hours=8)` creates 3 keys per day for a 3-day
window (9 keys total).

Two calls to `get_key_pair()` within the same time interval return the same
key, enabling consistent encryption across replicated services.

```python
import datetime
from vault_envelope import ScheduledKeyProvider, ProviderConfig

kp = ScheduledKeyProvider(ProviderConfig(
    client=client,
    key_name="my-derived-key",
    backend="transit",
    cache_size=128,
    days_past=1,
    days_future=1,
    daily_key_interval=datetime.timedelta(hours=8),
))
```

## Encryption and Decryption

Encryption and decryption use the [tink](https://github.com/tink-crypto/tink-py)
library for streaming AES-256-GCM-HKDF encryption.

### `new_encrypting_stream`

Creates a stream that encrypts data and writes it to a destination. A preamble
(magic bytes + protobuf header containing the EDK) is written before the
ciphertext. **Always use as a context manager** so the final AEAD
authentication tag is flushed on `__exit__`.

```python
import io
from vault_envelope import new_encrypting_stream

ciphertext_buf = io.BytesIO()

with new_encrypting_stream(kp, ciphertext_buf) as stream:
    stream.write(b"chunk one")
    stream.write(b"chunk two")
# authentication tag flushed here — ciphertext_buf is now complete
```

### Encrypting a file on disk

```python
from vault_envelope import new_encrypting_stream

with open("plaintext.bin", "rb") as src, open("encrypted.bin", "wb") as dst:
    with new_encrypting_stream(kp, dst) as stream:
        stream.write(src.read())
```

### Decrypting a file on disk

```python
from vault_envelope import new_decrypting_stream

with open("encrypted.bin", "rb") as src:
    decrypting_stream, header = new_decrypting_stream(kp, src)
    plaintext = decrypting_stream.read()

with open("decrypted.bin", "wb") as dst:
    dst.write(plaintext)
```

### `new_decrypting_stream`

Reads the EDK from the preamble, decrypts it via the key provider, and returns
a tink decrypting stream together with the parsed header. Unpack the return
value as a tuple:

```python
import io
from vault_envelope import new_decrypting_stream

decrypting_stream, header = new_decrypting_stream(kp, io.BytesIO(ciphertext))
plaintext = decrypting_stream.read()
```

The `header` object contains metadata such as algorithm name, creation
timestamp, and key data. Use `header_to_map(header)` to convert it to a plain
`dict` for logging or inspection.

## Additional Authenticated Data (AAD)

Both `new_encrypting_stream` and `new_decrypting_stream` accept an optional
`aad` keyword argument. The same bytes must be provided to both calls; a
mismatch causes decryption to fail with `DecryptionError`.

```python
aad = b"user-id:abc123"

with new_encrypting_stream(kp, ciphertext_buf, aad=aad) as stream:
    stream.write(plaintext)

decrypting_stream, header = new_decrypting_stream(kp, io.BytesIO(ciphertext), aad=aad)
```

## Error Handling

All SDK exceptions inherit from `EnvelopeError`:

| Exception | Raised when |
|-----------|-------------|
| `InvalidMagicError` | The magic bytes at the start of the stream are wrong or missing |
| `HeaderParseError` | The protobuf header cannot be read or parsed |
| `EncryptionError` | Encryption setup fails (nil provider, nil dest, AEAD error) |
| `DecryptionError` | AEAD tag verification fails or key decryption fails |
| `KeyProviderError` | A key provider fails to fetch or decrypt a key from Vault |

```python
from vault_envelope import EnvelopeError, DecryptionError, KeyProviderError

try:
    decrypting_stream, header = new_decrypting_stream(kp, src)
    plaintext = decrypting_stream.read()
except KeyProviderError as exc:
    # Vault was unreachable or returned an error
    print(f"Key error: {exc}")
except DecryptionError as exc:
    # Ciphertext was tampered with or AAD mismatch
    print(f"Decryption failed: {exc}")
except EnvelopeError as exc:
    # Any other SDK error
    print(f"SDK error: {exc}")
```

## Cross-Language Compatibility

Ciphertext produced by this SDK can be decrypted by the Go SDK, and vice
versa. Both SDKs use the same wire format:

```
[6 bytes MAGIC][4 bytes LE-uint32 header length][N bytes protobuf Header][tink AES-256-GCM-HKDF ciphertext]
```

The algorithm identifier is `OAE2-AES256-GCM96-HKDF` in both SDKs.

## Thread Safety

Both `TransitKeyProvider` and `ScheduledKeyProvider` are safe to use from
multiple threads concurrently. A single provider instance can be shared across
threads in a multi-threaded service without additional locking.

- `TransitKeyProvider` — the DEK cache uses an internal `threading.Lock`
- `ScheduledKeyProvider` — pre-generated keys are read-only after construction;
  the fallback cache also uses an internal `threading.Lock`

---

## Known Limitations

- **Decryption buffers the full ciphertext in memory.** The decrypting stream
  reads the entire input into a `BytesIO` buffer before decryption begins. This
  is sufficient for typical secrets and document payloads, but avoid decrypting
  multi-gigabyte files in memory-constrained environments. The Go SDK has the
  same behaviour for random-access decryption.

- **Python 3.12+ only.** The SDK targets Python 3.12 and later. Earlier Python
  versions are not tested and not supported.

---

## Support

Open an issue at
<https://github.com/hashicorp/vault-envelope-encryption-sdk-python/issues>.

For HashiCorp Vault questions, see the
[Vault documentation](https://developer.hashicorp.com/vault/docs) or the
[HashiCorp Discuss forum](https://discuss.hashicorp.com/c/vault).

---

## Release Process

> This section is for SDK maintainers.

### Versioning (semantic versioning)

| Change type | Version bump | Example |
|-------------|-------------|---------|
| Bug fix — no API change | Patch | `0.1.0` → `0.1.1` |
| New backward-compatible feature | Minor | `0.1.0` → `0.2.0` |
| Breaking API change | Major | `0.1.0` → `1.0.0` |

### Steps to cut a release

1. **Make your changes** on a feature branch and get the PR merged to `main`.
   All CI jobs must pass.

2. **Bump the version** in [`pyproject.toml`](pyproject.toml):
   ```toml
   version = "0.1.1"
   ```

3. **Update [`CHANGELOG.md`](CHANGELOG.md)** — move bullet points from
   `## [Unreleased]` into a new versioned section:
   ```markdown
   ## [0.1.1] — 2026-08-15
   ### Fixed
   - Description of what was fixed
   ```

4. **Commit and push** the version bump + changelog update. CI must pass.

5. **Tag and push**:
   ```bash
   git tag v0.1.1
   git push origin v0.1.1
   ```

6. Customers install the new version with:
   ```bash
   pip install git+https://github.com/hashicorp/vault-envelope-encryption-sdk-python.git@v0.1.1
   ```

> There is no automated publish workflow — this mirrors the Go SDK pattern
> where distribution is GitHub-tag-based with no registry.

---

*Copyright (c) 2026 HashiCorp, Inc. — [Mozilla Public License 2.0](LICENSE)*
