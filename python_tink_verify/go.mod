module github.com/hashicorp/vault-envelope-encryption-sdk-python/python_tink_verify

go 1.25.3

// Pin to the exact same tink-go version used by the production Go SDK
// (hashicorp/vault-envelope-encryption-sdk/go.mod). Step 6 must test
// Go v2.5.0 ↔ Python compatibility, not a newer unreleased wire format.
require github.com/tink-crypto/tink-go/v2 v2.5.0

require (
	golang.org/x/crypto v0.41.0 // indirect
	golang.org/x/sys v0.35.0 // indirect
	google.golang.org/protobuf v1.36.8 // indirect
)
