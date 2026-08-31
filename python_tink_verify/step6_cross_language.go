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
// Run: cd python_tink_verify && go run step6_cross_language.go | python3.12 step6_cross_language.py
//
// WARNING: TEST FILE ONLY — DO NOT USE ANY PATTERN FROM THIS FILE IN PRODUCTION.
// This file uses a fixed, sequential DEK (0x01..0x20) for deterministic test output.
// In production, DEKs must always be generated using a cryptographically secure
// random source (e.g. crypto/rand). A predictable DEK provides no security.

package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"log"

	"github.com/tink-crypto/tink-go/v2/streamingaead/subtle"
)

func main() {
	plaintext := []byte("cross-language compatibility test: Go encrypted, Python decrypted")
	aad := []byte("step6-cross-language-aad")

	// TEST ONLY: Fixed sequential DEK for deterministic output.
	// The Python side reads this DEK from stdin (hex line 1) and uses it to
	// decrypt — no shared secret needed between the two processes.
	// NEVER use a fixed or sequential DEK in production code.
	dek := make([]byte, 32)
	for i := range dek {
		dek[i] = byte(i + 1) // 0x01..0x20 — TEST ONLY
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
