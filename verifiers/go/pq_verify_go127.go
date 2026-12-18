//go:build go1.27

package main

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
)

func pqVerifierCapability() string { return "capable" }

func verifyMLDSA87(publicPEM string, message, signature []byte) (string, string) {
	block, _ := pem.Decode([]byte(publicPEM))
	if block == nil {
		return "invalid", "invalid public PEM"
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return "invalid", err.Error()
	}
	pk, ok := pub.(*mldsa.PublicKey)
	if !ok || pk.Parameters() != mldsa.MLDSA87() {
		got := "unknown"
		switch pub.(type) {
		case ed25519.PublicKey:
			got = "ed25519"
		}
		return "invalid", "expected ML-DSA-87, got " + got
	}
	if err := mldsa.Verify(pk, message, signature, nil); err != nil {
		return "invalid", "pq signature invalid"
	}
	return "ok", ""
}
