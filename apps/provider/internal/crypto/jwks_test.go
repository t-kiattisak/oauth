package crypto

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func TestKeyManager_GetJWKS(t *testing.T) {
	km := generateTestKeyManager(t)
	jwks := km.GetJWKS()

	if len(jwks.Keys) != 1 {
		t.Fatalf("expected 1 key in JWKS, got %d", len(jwks.Keys))
	}

	key := jwks.Keys[0]
	if key.Kty != "RSA" {
		t.Errorf("expected Kty=RSA, got %s", key.Kty)
	}
	if key.Use != "sig" {
		t.Errorf("expected Use=sig, got %s", key.Use)
	}
	if key.Alg != "RS256" {
		t.Errorf("expected Alg=RS256, got %s", key.Alg)
	}
	if key.Kid != km.KeyID {
		t.Errorf("expected Kid=%s, got %s", km.KeyID, key.Kid)
	}
	if key.N == "" || key.E == "" {
		t.Error("expected non-empty modulus (N) and exponent (E)")
	}
}

func TestLoadOrGenerateKeyManager(t *testing.T) {
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate test key: %v", err)
	}

	privKeyBytes := x509.MarshalPKCS1PrivateKey(privKey)
	pemBlock := &pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: privKeyBytes,
	}

	tempDir := t.TempDir()
	keyPath := filepath.Join(tempDir, "private.pem")
	err = os.WriteFile(keyPath, pem.EncodeToMemory(pemBlock), 0600)
	if err != nil {
		t.Fatalf("failed to write temp private key: %v", err)
	}

	km, err := LoadOrGenerateKeyManager(keyPath, "loaded-key-id")
	if err != nil {
		t.Fatalf("failed to load key manager: %v", err)
	}

	if km.KeyID != "loaded-key-id" {
		t.Errorf("expected KeyID=loaded-key-id, got %s", km.KeyID)
	}
	if km.PrivateKey == nil || km.PublicKey == nil {
		t.Fatal("expected non-nil private and public keys")
	}

	// Test non-existent file error handling
	_, err = LoadOrGenerateKeyManager(filepath.Join(tempDir, "non-existent.pem"), "dummy")
	if err == nil {
		t.Fatal("expected error when loading non-existent file, got nil")
	}
}
