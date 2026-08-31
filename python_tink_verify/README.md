# python_tink_verify

Verification scripts that prove the Python SDK's cryptographic output is
**byte-identical** to the Go SDK before any Vault-dependent code is written.

---

## Go SDK → Python SDK Mapping

Every constant, function and behaviour in `python_tink_verify/` is derived
directly from the Go SDK source at
`github.com/hashicorp/vault-envelope-encryption-sdk/envelope_encryption.go`.

The table below shows **exactly which Go line maps to which Python file**:

| Go source | Go symbol | Python file | Python symbol |
|---|---|---|---|
| `envelope_encryption.go:21` | `var MAGIC = []byte("VEE✉")` | `vault_envelope/_constants.py` | `MAGIC` |
| `envelope_encryption.go:23` | `const VERSION = 1` | `vault_envelope/_constants.py` | `VERSION` |
| `envelope_encryption.go:24` | `const algorithmName = "OAE2-AES256-GCM96-HKDF"` | `vault_envelope/_constants.py` | `ALGORITHM_NAME` |
| `envelope_encryption.go:25` | `const defaultHkdfAlgo = "SHA256"` | `vault_envelope/_constants.py` | `DEFAULT_HKDF_ALGO` |
| `envelope_encryption.go:26` | `const defaultCiphertextSegmentSize = 1024768` | `vault_envelope/_constants.py` | `DEFAULT_CIPHERTEXT_SEGMENT_SIZE` |
| `envelope_encryption.go:131` | `setupAead(header, keyPair.DEK)` | `vault_envelope/_aead.py` | `setup_aead()` |
| `envelope_encryption.go:147` | `subtle.NewAESGCMHKDF(dek, hkdfAlg, len(dek), int(ciphertextSegmentSize), 0)` | `vault_envelope/_crypto.py` | `make_streaming_aead()` |
| `envelope_encryption.go:133` | `aad := append(buffer.Bytes(), opts.aad...)` | `vault_envelope/_aad.py` | `build_aad()` |
| `envelope_encryption.go:44` | `NewEncryptingWriter(...)` | `vault_envelope/encryption.py` | `new_encrypting_writer()` |
| `envelope_encryption.go:154` | `NewDecryptingReader(...)` | `vault_envelope/encryption.py` | `new_decrypting_reader()` |
| `envelope_encryption.go:187` | `ReadHeader(...)` | `vault_envelope/header.py` | `read_header()` |
| `envelope_encryption.go:97-113` | preamble write (MAGIC + LE-uint32 + proto) | `vault_envelope/header.py` | `write_preamble()` |

---

## If the Go SDK Changes

When `envelope_encryption.go` is updated, check this table and update the
corresponding Python file. The most likely changes and their impact:

| What changes in Go | What to update in Python |
|---|---|
| `MAGIC` bytes | `_constants.py` → `MAGIC`, and `step2_constants.py` assertion |
| `defaultCiphertextSegmentSize` | `_constants.py` → `DEFAULT_CIPHERTEXT_SEGMENT_SIZE`, `step2_constants.py`, `step8_multi_segment.py` |
| `defaultHkdfAlgo` | `_constants.py` → `DEFAULT_HKDF_ALGO`, `step2_constants.py` |
| `subtle.NewAESGCMHKDF` parameters | `_crypto.py` → `make_streaming_aead()`, `step3_dek_injection.py` |
| `aad := append(buffer.Bytes(), opts.aad...)` | `_aad.py` → `build_aad()` — currently just `preamble + caller_aad` |
| Wire format (preamble layout) | `header.py` → `write_preamble()` / `read_header()`, `step5_sdk_header.py` |

**After any change** — run the 8 steps locally (see below) to confirm
byte-compatibility before pushing.

---

## Why These Scripts Exist

### The Missing Public API

The Go SDK creates a `StreamingAead` primitive by directly injecting a raw
DEK (Data Encryption Key) using a single call from `envelope_encryption.go`:

```go
// envelope_encryption.go line 147
return subtle.NewAESGCMHKDF(dek, hkdfAlg, len(dek), int(ciphertextSegmentSize), 0)
```

Python's Tink public API has **no equivalent**. It is key-management oriented —
it can generate new random keys but cannot accept an externally-managed raw DEK.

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
```

### Why Verification Is Needed

Because this workaround uses internal proto structures, the scripts here
prove that despite going through the back door, the output bytes are
**identical** to what Go's `subtle.NewAESGCMHKDF` produces.

**Step 6 is the critical test** — Go encrypts a known plaintext using the
exact call from `envelope_encryption.go`, Python decrypts it.

---

## Steps

| Step | File | What it verifies | Go source reference |
|------|------|-----------------|-------------------|
| 1 | `step1_install.sh` | Python SDK installs; tink + `vault_envelope` imports work | — |
| 2 | `step2_constants.py` | All wire-format constants match Go SDK values exactly | `envelope_encryption.go:21-26` |
| 3 | `step3_dek_injection.py` | `make_streaming_aead()` uses correct Tink parameters (inner header bytes 40/24) | `envelope_encryption.go:147` |
| 4 | `step4_integrity.py` | Wrong AAD, tampered ciphertext, and wrong DEK are all rejected | `envelope_encryption.go:133` |
| 5 | `step5_sdk_header.py` | Full SDK wire-format round-trip (MAGIC + header + ciphertext) | `envelope_encryption.go:97-140` |
| 6 | `step6_cross_language.*` | **Go encrypts → Python decrypts** — the core compatibility proof | `envelope_encryption.go:147` |
| 7 | `step7_output_prefix.py` | `OutputPrefixType.RAW` enforced — no 5-byte Tink key-ID prefix | `envelope_encryption.go:147` |
| 8 | `step8_multi_segment.py` | Payloads crossing segment boundaries round-trip correctly | `envelope_encryption.go:26` |

---

## Running Locally (with expected output)

Activate the venv first:
```bash
source .venv/bin/activate
```

### Step 1 — Install Python SDK + verify imports
```bash
bash python_tink_verify/step1_install.sh
```
Expected output:
```
=== Step 1: Install Python SDK + verify tink imports ===
OK: tink imports verified
OK: vault_envelope._crypto imported
OK: vault_envelope._aad imported
PASS: step1_install
```

### Step 2 — Wire-format constants
```bash
python3.12 python_tink_verify/step2_constants.py
```
Expected output:
```
=== Step 2: Wire-format constants ===
OK: MAGIC = b'VEE\xe2\x9c\x89' (6 bytes)
OK: VERSION = 1
OK: ALGORITHM_NAME = 'OAE2-AES256-GCM96-HKDF'
OK: DEFAULT_HKDF_ALGO = 'SHA256'
OK: DEFAULT_CIPHERTEXT_SEGMENT_SIZE = 1024768
PASS: step2_constants
```

### Step 3 — Raw DEK injection
```bash
python3.12 python_tink_verify/step3_dek_injection.py
```
Expected output:
```
=== Step 3: Raw DEK injection ===
OK: make_streaming_aead(32-byte dek) returned without error
OK: AES-256 ciphertext first byte = 40 (expected 40)
OK: make_streaming_aead(16-byte dek) returned without error
OK: AES-128 ciphertext first byte = 24 (expected 24)
OK: 15-byte DEK raises ValueError: invalid DEK length 15: must be 16 or 32 bytes
PASS: step3_dek_injection
```

### Step 4 — Integrity checks
```bash
python3.12 python_tink_verify/step4_integrity.py
```
Expected output:
```
=== Step 4: Integrity checks ===
OK: correct AAD decrypts successfully
OK: wrong AAD raises TinkError
OK: tampered ciphertext raises TinkError
OK: wrong DEK raises TinkError
PASS: step4_integrity
```

### Step 5 — Full SDK wire-format round-trip
```bash
python3.12 python_tink_verify/step5_sdk_header.py
```
Expected output:
```
=== Step 5: Full SDK wire-format round-trip ===
OK: blob starts with MAGIC b'VEE\xe2\x9c\x89'
OK: LE-uint32 header length = <N>      ← varies by proto size
OK: preamble = <N> bytes, ciphertext = <N> bytes
OK: decrypted plaintext matches: b'full SDK wire-format round-trip test'
OK: wrong AAD rejected: TinkError
PASS: step5_sdk_header
```

### Step 6 — Cross-language (Go encrypt → Python decrypt)
> Requires Go installed locally (`go version`)
```bash
cd python_tink_verify && go run step6_cross_language.go | python3.12 step6_cross_language.py
```
Expected output:
```
=== Step 6 (Python): Cross-language Go→Python decryption ===
OK: received DEK (32 bytes), AAD (24 bytes), ciphertext (121 bytes)
OK: decrypted plaintext = b'cross-language compatibility test: Go encrypted, Python decrypted'
PASS: step6_cross_language
```

### Step 7 — OutputPrefixType.RAW enforcement
```bash
python3.12 python_tink_verify/step7_output_prefix.py
```
Expected output:
```
=== Step 7: OutputPrefixType.RAW enforcement ===
OK: AES-256 ciphertext[0] = 40 → OutputPrefixType.RAW confirmed
OK: AES-128 ciphertext[0] = 24 → OutputPrefixType.RAW confirmed
PASS: step7_output_prefix
```

### Step 8 — Multi-segment streaming
```bash
python3.12 python_tink_verify/step8_multi_segment.py
```
Expected output:
```
=== Step 8: Multi-segment streaming ===
OK: single segment (1024768 bytes) round-trip passed
OK: segment+1 (1024769 bytes) boundary round-trip passed
OK: three segments (3074304 bytes) round-trip passed
OK: small payload (13 bytes) round-trip passed
PASS: step8_multi_segment
```

---

## Run All Steps at Once
```bash
source .venv/bin/activate
bash python_tink_verify/step1_install.sh && \
python3.12 python_tink_verify/step2_constants.py && \
python3.12 python_tink_verify/step3_dek_injection.py && \
python3.12 python_tink_verify/step4_integrity.py && \
python3.12 python_tink_verify/step5_sdk_header.py && \
(cd python_tink_verify && go run step6_cross_language.go | python3.12 step6_cross_language.py) && \
python3.12 python_tink_verify/step7_output_prefix.py && \
python3.12 python_tink_verify/step8_multi_segment.py && \
echo "ALL STEPS PASSED"
```

---

## Go Parameters That Must Match Python Exactly

| Parameter | Value | Go source | Consequence if wrong |
|-----------|-------|-----------|----------------------|
| `OutputPrefixType` | `RAW` | implicit in `subtle.NewAESGCMHKDF` | Go ciphertext has no key-ID prefix; Python would look for one and fail |
| `hkdf_hash_type` | `SHA256` | `envelope_encryption.go:25,147` | Different HKDF output → wrong derived key → decryption failure |
| `derived_key_size` | `len(dek)` | `envelope_encryption.go:147` | 16 → AES-128, 32 → AES-256; mismatch → decryption failure |
| `ciphertext_segment_size` | `1_024_768` | `envelope_encryption.go:26,147` | Segment boundary mismatch → streaming read failure |
| AAD construction | `preamble + caller_aad` | `envelope_encryption.go:133` | AAD mismatch → Tink rejects ciphertext as tampered |
