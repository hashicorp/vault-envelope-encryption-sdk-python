// Copyright IBM Corp. 2026
// SPDX-License-Identifier: MPL-2.0
//
// go_decrypt.go — Go helper used by tests/test_cross_language.py.
//
// Decrypts a hex-encoded SDK blob (produced by the Python SDK) using the real
// Go SDK (NewDecryptingReader) and prints the recovered plaintext as a hex
// string to stdout.  The Python test encodes the plaintext as hex, calls this
// helper, and asserts the output matches the original bytes.
//
// By default uses TransitKeyProvider.  Pass -use-scheduled to use
// ScheduledKeyProvider (required when decrypting blobs encrypted by
// ScheduledKeyProvider, because derived keys need the same context).
//
// Usage:
//
//	go run go_decrypt.go \
//	    -key-name test-key \
//	    -backend transit \
//	    -ciphertext-hex <hex> \
//	    [-vault-addr http://localhost:8200] \
//	    [-vault-token root] \
//	    [-aad raw-string] \
//	    [-use-scheduled] \
//	    [-days-past 1] \
//	    [-days-future 1] \
//	    [-interval-hours 24]
//
// Output: one line — hex-encoded recovered plaintext.
// Errors: non-zero exit + message on stderr.

package main

import (
	"bytes"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"time"

	vault "github.com/hashicorp/vault/api"

	envelope "github.com/hashicorp/vault-envelope-encryption-sdk"
)

func main() {
	keyName := flag.String("key-name", "", "Transit key name (required)")
	backend := flag.String("backend", "", "Transit backend mount path (required)")
	vaultAddr := flag.String("vault-addr", "http://localhost:8200", "Vault address")
	vaultToken := flag.String("vault-token", "root", "Vault token")
	aadStr := flag.String("aad", "", "Additional authenticated data (raw string)")
	ciphertextHex := flag.String("ciphertext-hex", "", "Hex-encoded ciphertext blob (required)")
	useScheduled := flag.Bool("use-scheduled", false, "Use ScheduledKeyProvider instead of TransitKeyProvider")
	daysPast := flag.Int("days-past", 1, "ScheduledKeyProvider: days in the past")
	daysFuture := flag.Int("days-future", 1, "ScheduledKeyProvider: days in the future")
	intervalHours := flag.Int("interval-hours", 24, "ScheduledKeyProvider: key interval in hours")
	flag.Parse()

	if *keyName == "" {
		fmt.Fprintln(os.Stderr, "error: -key-name is required")
		os.Exit(1)
	}
	if *backend == "" {
		fmt.Fprintln(os.Stderr, "error: -backend is required")
		os.Exit(1)
	}
	if *ciphertextHex == "" {
		fmt.Fprintln(os.Stderr, "error: -ciphertext-hex is required")
		os.Exit(1)
	}

	// Decode the hex blob.
	ciphertext, err := hex.DecodeString(*ciphertextHex)
	if err != nil {
		log.Fatalf("hex.DecodeString: %v", err)
	}

	// Build an authenticated Vault client.
	cfg := vault.DefaultConfig()
	cfg.Address = *vaultAddr
	client, err := vault.NewClient(cfg)
	if err != nil {
		log.Fatalf("vault.NewClient: %v", err)
	}
	client.SetToken(*vaultToken)

	// Create the key provider.
	var provider envelope.KeyProvider
	if *useScheduled {
		provider, err = envelope.NewScheduledKeyProvider(envelope.ProviderConfig{
			Client:           client,
			KeyName:          *keyName,
			Backend:          *backend,
			CacheSize:        1,
			DaysPast:         *daysPast,
			DaysFuture:       *daysFuture,
			DailyKeyInterval: time.Duration(*intervalHours) * time.Hour,
		})
	} else {
		provider, err = envelope.NewTransitKeyProvider(envelope.ProviderConfig{
			Client:    client,
			KeyName:   *keyName,
			Backend:   *backend,
			CacheSize: 1,
		})
	}
	if err != nil {
		log.Fatalf("NewKeyProvider: %v", err)
	}

	// Decrypt.
	opts := []envelope.Option{
		envelope.WithAad([]byte(*aadStr)),
	}
	r, err := envelope.NewDecryptingReader(provider, bytes.NewReader(ciphertext), opts...)
	if err != nil {
		log.Fatalf("NewDecryptingReader: %v", err)
	}

	plaintext, err := io.ReadAll(r)
	if err != nil {
		log.Fatalf("ReadAll: %v", err)
	}

	// Print the hex-encoded plaintext to stdout.
	fmt.Println(hex.EncodeToString(plaintext))
}
