package crypto

import (
	"crypto/sha256"
	"encoding/base64"
	"testing"
)

func TestValidatePKCE_S256(t *testing.T) {
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	h := sha256.Sum256([]byte(verifier))
	expectedChallenge := base64.RawURLEncoding.EncodeToString(h[:])

	// Verify standard S256 with explicit method
	err := ValidatePKCE(verifier, expectedChallenge, "S256")
	if err != nil {
		t.Fatalf("expected valid PKCE S256 check, got error: %v", err)
	}

	// Verify standard S256 with default (empty) method
	err = ValidatePKCE(verifier, expectedChallenge, "")
	if err != nil {
		t.Fatalf("expected valid PKCE default (S256) check, got error: %v", err)
	}

	// Verify mismatch fails
	err = ValidatePKCE("wrong_verifier_string_1234567890_abcdefg", expectedChallenge, "S256")
	if err == nil {
		t.Fatal("expected error on mismatched code_verifier, got nil")
	}
}

func TestValidatePKCE_Plain(t *testing.T) {
	verifier := "plain_secret_code_1234567890_abcdefghij"
	challenge := verifier

	err := ValidatePKCE(verifier, challenge, "plain")
	if err != nil {
		t.Fatalf("expected valid PKCE plain check, got error: %v", err)
	}

	err = ValidatePKCE("wrong_secret", challenge, "plain")
	if err == nil {
		t.Fatal("expected error on mismatched plain verifier, got nil")
	}
}

func TestValidatePKCE_EdgeCases(t *testing.T) {
	// If no code challenge was provided, validation should pass (PKCE optional if not requested)
	if err := ValidatePKCE("", "", ""); err != nil {
		t.Fatalf("expected nil error when code_challenge is empty, got: %v", err)
	}

	// If code challenge was set but verifier is empty, must fail
	if err := ValidatePKCE("", "some_challenge", "S256"); err == nil {
		t.Fatal("expected error when code_verifier is empty but challenge is present")
	}

	// Unsupported method
	h := sha256.Sum256([]byte("test"))
	ch := base64.RawURLEncoding.EncodeToString(h[:])
	if err := ValidatePKCE("test", ch, "SHA512"); err == nil {
		t.Fatal("expected error for unsupported method SHA512, got nil")
	}
}
