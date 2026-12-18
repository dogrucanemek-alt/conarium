package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func edMaterial(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func signCountersign(t *testing.T, rec map[string]any, keyID string, priv ed25519.PrivateKey) string {
	t.Helper()
	digest, err := countersignDigest(rec)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, []byte(digest))
	rec["sig"] = map[string]any{
		"alg":   "Ed25519",
		"keyId": keyID,
		"value": base64.StdEncoding.EncodeToString(sig),
	}
	return digest
}

func hybridBody() map[string]any {
	return map[string]any{
		"type":     "submit",
		"id":       "a",
		"digest":   "sha256:" + strings.Repeat("ab", 32),
		"hash":     strings.Repeat("11", 32),
		"seq":      float64(1),
		"prevHash": strings.Repeat("00", 32),
		"owner":    "acme",
		"edKeyId":  "ed-1",
		"pqKeyId":  "0011223344556677",
		"role":     "countersign-submit",
		"pqSig": map[string]any{
			"alg":   "ML-DSA-87",
			"keyId": "0011223344556677",
			"value": base64.StdEncoding.EncodeToString([]byte{1, 2, 3, 4}),
		},
	}
}

func TestLegacyPinnedPqOnIncapableRuntimeDoesNotRefuse(t *testing.T) {
	pub, priv := edMaterial(t)
	rec := hybridBody()
	digest := signCountersign(t, rec, "ed-1", priv)
	keys := map[string]ed25519.PublicKey{"ed-1": pub}
	pin := pqPin{keyID: "0011223344556677", pem: "unused"}

	ed, pq, refusals := judgeCountersign(rec, "submit", "legacy", keys, pin, digest, "incapable")
	if ed != "ok" || pq != "unsupported-runtime" || len(refusals) != 0 {
		t.Fatalf("legacy pinned incapable: ed=%s pq=%s refusals=%v", ed, pq, refusals)
	}

	for _, policy := range []string{"hybrid-optional", "hybrid-required"} {
		_, pq, refusals = judgeCountersign(rec, "submit", policy, keys, pin, digest, "incapable")
		if pq != "unsupported-runtime" || !hasRefusal(refusals, "pq-unsupported-runtime") {
			t.Fatalf("%s pinned incapable: pq=%s refusals=%v", policy, pq, refusals)
		}
	}
}

func TestHybridRecordRequiresRoleAndEdKeyId(t *testing.T) {
	pub, priv := edMaterial(t)
	keys := map[string]ed25519.PublicKey{"ed-1": pub}
	pin := pqPin{keyID: "0011223344556677"}

	noRole := hybridBody()
	delete(noRole, "role")
	digest := signCountersign(t, noRole, "ed-1", priv)
	ed, pq, refusals := judgeCountersign(noRole, "submit", "legacy", keys, pin, digest, "incapable")
	if ed != "ok" || pq != "unsupported-runtime" || !hasRefusal(refusals, "wrong-role") {
		t.Fatalf("missing role: ed=%s pq=%s refusals=%v", ed, pq, refusals)
	}

	noEd := hybridBody()
	delete(noEd, "edKeyId")
	digest = signCountersign(t, noEd, "ed-1", priv)
	ed, pq, refusals = judgeCountersign(noEd, "submit", "legacy", keys, pin, digest, "incapable")
	if ed != "invalid" || pq != "unsupported-runtime" || !hasRefusal(refusals, "ed25519-invalid") {
		t.Fatalf("missing edKeyId: ed=%s pq=%s refusals=%v", ed, pq, refusals)
	}
}

func TestClassicRecordMayOmitRoleAndEdKeyId(t *testing.T) {
	pub, priv := edMaterial(t)
	rec := map[string]any{
		"type":     "stamp",
		"id":       "c",
		"digest":   "sha256:" + strings.Repeat("cd", 32),
		"hash":     strings.Repeat("22", 32),
		"seq":      float64(1),
		"prevHash": strings.Repeat("00", 32),
	}
	digest := signCountersign(t, rec, "ed-1", priv)
	keys := map[string]ed25519.PublicKey{"ed-1": pub}
	ed, pq, refusals := judgeCountersign(rec, "stamp", "legacy", keys, pqPin{}, digest, "incapable")
	if ed != "ok" || pq != "missing" || len(refusals) != 0 {
		t.Fatalf("classic legacy: ed=%s pq=%s refusals=%v", ed, pq, refusals)
	}

	rec["role"] = "countersign-submit"
	digest = signCountersign(t, rec, "ed-1", priv)
	_, _, refusals = judgeCountersign(rec, "stamp", "legacy", keys, pqPin{}, digest, "capable")
	if !hasRefusal(refusals, "wrong-role") {
		t.Fatalf("classic wrong role: refusals=%v", refusals)
	}
}

func TestLoadPqPinRefusesEmptySidecar(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	raw := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	dir := t.TempDir()
	path := filepath.Join(dir, "pq.pub.pem")
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".keyid", []byte(" \n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, code, msg := loadPqPin(path)
	if code != 13 || !strings.Contains(msg, "empty keyId sidecar") {
		t.Fatalf("empty sidecar code=%d msg=%q", code, msg)
	}
	if err := os.Remove(path + ".keyid"); err != nil {
		t.Fatal(err)
	}
	pin, code, msg := loadPqPin(path)
	if code != 0 || pin.keyID == "" {
		t.Fatalf("absent sidecar code=%d msg=%q id=%q", code, msg, pin.keyID)
	}
}
