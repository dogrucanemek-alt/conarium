//go:build !go1.27

package main

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
)

func pqVerifierCapability() string { return "incapable" }

func verifyMLDSA87(publicPEM string, _, _ []byte) (string, string) {
	block, _ := pem.Decode([]byte(publicPEM))
	if block == nil {
		return "unsupported-runtime", "ML-DSA-87 unsupported-runtime"
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return "unsupported-runtime", "ML-DSA-87 unsupported-runtime"
	}
	if _, ok := pub.(ed25519.PublicKey); ok {
		return "invalid", "expected ML-DSA-87, got ed25519"
	}
	return "unsupported-runtime", "ML-DSA-87 unsupported-runtime"
}
