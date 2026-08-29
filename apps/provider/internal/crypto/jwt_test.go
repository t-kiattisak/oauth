package crypto

import (
	"crypto/rand"
	"crypto/rsa"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func generateTestKeyManager(t *testing.T) *KeyManager {
	t.Helper()
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate test RSA key: %v", err)
	}
	return &KeyManager{
		PrivateKey: privKey,
		PublicKey:  &privKey.PublicKey,
		KeyID:      "test-key-id-12345",
	}
}

func TestGenerateAccessToken(t *testing.T) {
	km := generateTestKeyManager(t)
	issuer := "http://localhost:8080"
	clientID := "test-client"
	userID := "user-uuid-1"
	scope := "openid profile email"
	duration := 15 * time.Minute

	tokenStr, err := GenerateAccessToken(km, issuer, clientID, userID, scope, duration)
	if err != nil {
		t.Fatalf("unexpected error generating access token: %v", err)
	}

	// Parse and validate token with public key
	token, err := jwt.ParseWithClaims(tokenStr, &TokenClaims{}, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodRSA); !ok {
			t.Fatalf("unexpected signing method: %v", token.Header["alg"])
		}
		return km.PublicKey, nil
	})

	if err != nil {
		t.Fatalf("failed to parse generated access token: %v", err)
	}

	if !token.Valid {
		t.Fatal("token is invalid")
	}

	claims, ok := token.Claims.(*TokenClaims)
	if !ok {
		t.Fatal("claims is not of type *TokenClaims")
	}

	if claims.Subject != userID {
		t.Errorf("expected Subject=%s, got %s", userID, claims.Subject)
	}
	if claims.Issuer != issuer {
		t.Errorf("expected Issuer=%s, got %s", issuer, claims.Issuer)
	}
	if claims.ClientID != clientID {
		t.Errorf("expected ClientID=%s, got %s", clientID, claims.ClientID)
	}
	if claims.Scope != scope {
		t.Errorf("expected Scope=%s, got %s", scope, claims.Scope)
	}
	if token.Header["kid"] != km.KeyID {
		t.Errorf("expected kid=%s, got %v", km.KeyID, token.Header["kid"])
	}
}

func TestGenerateIDToken(t *testing.T) {
	km := generateTestKeyManager(t)
	issuer := "http://localhost:8080"
	clientID := "test-client"
	userID := "user-uuid-1"
	email := "alex@example.com"
	name := "Alex Mercer"
	picture := "https://example.com/avatar.png"
	nonce := "random-nonce-xyz"
	duration := 1 * time.Hour

	tokenStr, err := GenerateIDToken(km, issuer, clientID, userID, email, name, picture, nonce, duration)
	if err != nil {
		t.Fatalf("unexpected error generating ID token: %v", err)
	}

	token, err := jwt.ParseWithClaims(tokenStr, &TokenClaims{}, func(token *jwt.Token) (interface{}, error) {
		return km.PublicKey, nil
	})
	if err != nil {
		t.Fatalf("failed to parse generated ID token: %v", err)
	}

	claims, ok := token.Claims.(*TokenClaims)
	if !ok || !token.Valid {
		t.Fatal("invalid token claims")
	}

	if claims.Email != email {
		t.Errorf("expected Email=%s, got %s", email, claims.Email)
	}
	if claims.Name != name {
		t.Errorf("expected Name=%s, got %s", name, claims.Name)
	}
	if claims.Picture != picture {
		t.Errorf("expected Picture=%s, got %s", picture, claims.Picture)
	}
	if claims.Nonce != nonce {
		t.Errorf("expected Nonce=%s, got %s", nonce, claims.Nonce)
	}
}

func TestGenerateRandomString(t *testing.T) {
	str1, err := GenerateRandomString(32)
	if err != nil {
		t.Fatalf("failed to generate random string: %v", err)
	}
	// 32 bytes hex encoded is 64 characters
	if len(str1) != 64 {
		t.Errorf("expected length 64, got %d", len(str1))
	}

	str2, err := GenerateRandomString(32)
	if err != nil {
		t.Fatalf("failed to generate random string: %v", err)
	}
	if str1 == str2 {
		t.Error("expected randomly generated strings to differ, got duplicates")
	}
}
