// Copyright IBM Corp. 2025, 2026
// SPDX-License-Identifier: MPL-2.0
//
// Step 6 (Go side) — Cross-language: encrypt a known plaintext using Go's
// tink AES-GCM-HKDF streaming primitive and write the result to stdout for
// the Python side (step6_cross_language.py) to decrypt.
//
// Protocol:
//   stdout line 1: hex-encoded DEK
//   stdout line 2: hex-encoded AAD
//   stdout line 3: hex-encoded ciphertext (raw tink streaming bytes)
//
// Run: go run python_tink_verify/step6_cross_language.go | python3.12 python_tink_verify/step6_cross_language.py

//go:build ignore

package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"log"

	"github.com/tink-crypto/tink-go/v2/aead/subtle"
)

func main() {
	plaintext := []byte("cross-language compatibility test: Go encrypted, Python decrypted")
	aad := []byte("step6-cross-language-aad")

	// Fixed DEK for deterministic test output — 32 bytes = AES-256.
	// In production a random DEK would be used; here we use a fixed value so
	// the Python side can decode the hex from stdin without a shared secret.
	dek := make([]byte, 32)
	for i := range dek {
		dek[i] = byte(i + 1) // 0x01..0x20
	}

	// Go equivalent: subtle.NewAESGCMHKDF(dek, "SHA256", len(dek), 1024768, 0)
	sa, err := subtle.NewAESGCMHKDF(dek, "SHA256", len(dek), 1024768, 0)
	if err != nil {
		log.Fatalf("NewAESGCMHKDF: %v", err)
	}

	var buf bytes.Buffer
	w, err := sa.NewEncryptingWriter(&buf, aad)
	if err != nil {
		log.Fatalf("NewEncryptingWriter: %v", err)
	}
	if _, err := w.Write(plaintext); err != nil {
		log.Fatalf("Write: %v", err)
	}
	if err := w.Close(); err != nil {
		log.Fatalf("Close: %v", err)
	}

	fmt.Println(hex.EncodeToString(dek))
	fmt.Println(hex.EncodeToString(aad))
	fmt.Println(hex.EncodeToString(buf.Bytes()))
}
