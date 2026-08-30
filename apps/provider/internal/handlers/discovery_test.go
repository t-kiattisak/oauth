package handlers

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/kiattisak/oauth-provider/internal/crypto"
)

func TestHandleDiscovery(t *testing.T) {
	issuer := "http://localhost:8080"
	handler := HandleDiscovery(issuer)

	req := httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}

	contentType := rec.Header().Get("Content-Type")
	if contentType != "application/json" {
		t.Errorf("expected Content-Type application/json, got %s", contentType)
	}

	var config OpenIDConfig
	if err := json.Unmarshal(rec.Body.Bytes(), &config); err != nil {
		t.Fatalf("failed to decode JSON response: %v", err)
	}

	if config.Issuer != issuer {
		t.Errorf("expected Issuer=%s, got %s", issuer, config.Issuer)
	}
	if config.AuthorizationEndpoint != issuer+"/oauth/authorize" {
		t.Errorf("expected AuthorizationEndpoint=%s, got %s", issuer+"/oauth/authorize", config.AuthorizationEndpoint)
	}
	if config.TokenEndpoint != issuer+"/oauth/token" {
		t.Errorf("expected TokenEndpoint=%s, got %s", issuer+"/oauth/token", config.TokenEndpoint)
	}
	if config.JwksURI != issuer+"/.well-known/jwks.json" {
		t.Errorf("expected JwksURI=%s, got %s", issuer+"/.well-known/jwks.json", config.JwksURI)
	}
	if config.RevocationEndpoint != issuer+"/oauth/revoke" {
		t.Errorf("expected RevocationEndpoint=%s, got %s", issuer+"/oauth/revoke", config.RevocationEndpoint)
	}
	if config.IntrospectionEndpoint != issuer+"/oauth/introspect" {
		t.Errorf("expected IntrospectionEndpoint=%s, got %s", issuer+"/oauth/introspect", config.IntrospectionEndpoint)
	}
}

func TestHandleJWKS(t *testing.T) {
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate test key: %v", err)
	}

	km := &crypto.KeyManager{
		PrivateKey: privKey,
		PublicKey:  &privKey.PublicKey,
		KeyID:      "test-key-jwks",
	}

	handler := HandleJWKS(km)

	req := httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}

	var jwks crypto.JWKS
	if err := json.Unmarshal(rec.Body.Bytes(), &jwks); err != nil {
		t.Fatalf("failed to decode JWKS JSON: %v", err)
	}

	if len(jwks.Keys) != 1 {
		t.Fatalf("expected 1 key in JWKS response, got %d", len(jwks.Keys))
	}
	if jwks.Keys[0].Kid != km.KeyID {
		t.Errorf("expected Kid=%s, got %s", km.KeyID, jwks.Keys[0].Kid)
	}
	if jwks.Keys[0].Alg != "RS256" {
		t.Errorf("expected Alg=RS256, got %s", jwks.Keys[0].Alg)
	}
}
