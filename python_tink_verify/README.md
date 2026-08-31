# python_tink_verify

Verification scripts that prove the Python SDK's cryptographic output is
**byte-identical** to the Go SDK before any Vault-dependent code is written.

---

## Why These Scripts Exist

### The Missing Public API

The Go SDK creates a `StreamingAead` primitive by directly injecting a raw
DEK (Data Encryption Key) using a single call:

```go
subtle.NewAESGCMHKDF(dek, "SHA256", len(dek), 1024768, 0)
```

Python's Tink public API has **no equivalent**. It is key-management oriented —
it can generate new random keys but cannot accept an externally-managed raw DEK:

```python
# Python public API — generates a NEW random key, cannot inject a DEK
keyset_handle = tink.new_keyset_handle(
    streaming_aead.aes_gcm_hkdf_streaming_key_template()
)
```

Go's `subtle` package is an intentional low-level escape hatch for injecting
externally-managed keys. Python Tink never exposed this.

### The Workaround

`vault_envelope/_crypto.py` works around this by hand-building the Tink
keyset proto and loading it via the internal binary format:

```python
key_proto = aes_gcm_hkdf_streaming_pb2.AesGcmHkdfStreamingKey(
    key_value=dek,  # ← inject the raw DEK here
    params=aes_gcm_hkdf_streaming_pb2.AesGcmHkdfStreamingParams(
        ciphertext_segment_size=1_024_768,
        derived_key_size=len(dek),
        hkdf_hash_type=common_pb2.SHA256,
    ),
    version=0,
)
keyset = tink_pb2.Keyset(...)
handle = proto_keyset_format.parse(keyset.SerializeToString(), secret_key_access.TOKEN)
```

This achieves the same result as `subtle.NewAESGCMHKDF` but via internal
proto structures rather than a public API.

### Why Verification Is Needed

Because this workaround uses **undocumented internal proto structures**, the
scripts here exist to prove that despite going through the back door, the
output bytes are **identical** to what Go's `subtle.NewAESGCMHKDF` produces.

**Step 6 is the critical test** — Go encrypts a known plaintext, Python
decrypts it. If the Tink parameters (segment size, hash type, key size,
output prefix type) differ by even one field, decryption fails.

---

## Steps

| Step | File | What it verifies |
|------|------|-----------------|
| 1 | `step1_install.sh` | Python SDK installs correctly; tink + `vault_envelope` imports work |
| 2 | `step2_constants.py` | All wire-format constants match Go SDK values exactly |
| 3 | `step3_dek_injection.py` | `make_streaming_aead()` uses correct Tink parameters (inner header bytes 40/24) |
| 4 | `step4_integrity.py` | Wrong AAD, tampered ciphertext, and wrong DEK are all rejected |
| 5 | `step5_sdk_header.py` | Full SDK wire-format round-trip (MAGIC + header + ciphertext) |
| 6 | `step6_cross_language.*` | **Go encrypts → Python decrypts** — the core compatibility proof |
| 7 | `step7_output_prefix.py` | `OutputPrefixType.RAW` is enforced — no 5-byte Tink key-ID prefix |
| 8 | `step8_multi_segment.py` | Payloads crossing segment boundaries (1×, 1×+1, 3× segments) round-trip correctly |

---

## Running Locally

```bash
# From the repo root, with venv activated
source .venv/bin/activate

bash python_tink_verify/step1_install.sh
python3.12 python_tink_verify/step2_constants.py
python3.12 python_tink_verify/step3_dek_injection.py
python3.12 python_tink_verify/step4_integrity.py
python3.12 python_tink_verify/step5_sdk_header.py
go run python_tink_verify/step6_cross_language.go | python3.12 python_tink_verify/step6_cross_language.py
python3.12 python_tink_verify/step7_output_prefix.py
python3.12 python_tink_verify/step8_multi_segment.py
```

> Step 6 requires Go to be installed locally (`go version`).

---

## Go Parameters That Must Match Python Exactly

| Parameter | Value | Consequence if wrong |
|-----------|-------|----------------------|
| `OutputPrefixType` | `RAW` | Go ciphertext has no key-ID prefix; Python would look for one and fail |
| `hkdf_hash_type` | `SHA256` | Different HKDF output → wrong derived key → decryption failure |
| `derived_key_size` | `len(dek)` | 16 → AES-128, 32 → AES-256; mismatch → decryption failure |
| `ciphertext_segment_size` | `1_024_768` | Segment boundary mismatch → streaming read failure |
