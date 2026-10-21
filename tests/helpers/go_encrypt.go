// Copyright IBM Corp. 2026
// SPDX-License-Identifier: MPL-2.0
//
// go_encrypt.go — Go helper used by tests/test_cross_language.py.
//
// Encrypts a plaintext using the real Go SDK (NewEncryptingWriter) and prints
// the resulting blob (MAGIC + proto Header + tink ciphertext) as a hex string
// to stdout.  The Python test reads this hex, decodes it, and decrypts it via
// new_decrypting_stream() to prove byte-level wire-format compatibility.
//
// Usage:
//
//	go run go_encrypt.go \
//	    -key-name test-key \
//	    -backend transit \
//	    [-vault-addr http://localhost:8200] \
//	    [-vault-token root] \
//	    [-aad base64-or-empty-string] \
//	    [-plaintext "hello"] \
//	    [-omit-key-data]
//
// Output: one line — hex-encoded ciphertext blob.
// Errors: non-zero exit + message on stderr.

package main

import (
	"bytes"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"os"

	vault "github.com/hashicorp/vault/api"

	envelope "github.com/hashicorp/vault-envelope-encryption-sdk"
)

func main() {
	keyName := flag.String("key-name", "", "Transit key name (required)")
	backend := flag.String("backend", "", "Transit backend mount path (required)")
	vaultAddr := flag.String("vault-addr", "http://localhost:8200", "Vault address")
	vaultToken := flag.String("vault-token", "root", "Vault token")
	aadStr := flag.String("aad", "", "Additional authenticated data (raw string)")
	plaintext := flag.String("plaintext", "cross-language test plaintext", "Plaintext to encrypt")
	omitKeyData := flag.Bool("omit-key-data", false, "Strip key metadata from header")
	flag.Parse()

	if *keyName == "" {
		fmt.Fprintln(os.Stderr, "error: -key-name is required")
		os.Exit(1)
	}
	if *backend == "" {
		fmt.Fprintln(os.Stderr, "error: -backend is required")
		os.Exit(1)
	}

	// Build an authenticated Vault client.
	cfg := vault.DefaultConfig()
	cfg.Address = *vaultAddr
	client, err := vault.NewClient(cfg)
	if err != nil {
		log.Fatalf("vault.NewClient: %v", err)
	}
	client.SetToken(*vaultToken)

	// Create a TransitKeyProvider using the real Go SDK.
	provider, err := envelope.NewTransitKeyProvider(envelope.ProviderConfig{
		Client:    client,
		KeyName:   *keyName,
		Backend:   *backend,
		CacheSize: 1,
	})
	if err != nil {
		log.Fatalf("NewTransitKeyProvider: %v", err)
	}

	// Build options.
	opts := []envelope.Option{
		envelope.WithAad([]byte(*aadStr)),
	}
	if *omitKeyData {
		opts = append(opts, envelope.WithOmitKeyData(true))
	}

	// Encrypt.
	var buf bytes.Buffer
	w, err := envelope.NewEncryptingWriter(provider, &buf, opts...)
	if err != nil {
		log.Fatalf("NewEncryptingWriter: %v", err)
	}
	if _, err := w.Write([]byte(*plaintext)); err != nil {
		log.Fatalf("Write: %v", err)
	}
	if err := w.Close(); err != nil {
		log.Fatalf("Close: %v", err)
	}

	// Print the hex-encoded blob to stdout.
	fmt.Println(hex.EncodeToString(buf.Bytes()))
}
