package handlers

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/kiattisak/oauth-provider/internal/crypto"
	"github.com/kiattisak/oauth-provider/internal/models"
)

func TestHandleIntrospect_ActiveAccessToken(t *testing.T) {
	privKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	km := &crypto.KeyManager{
		PrivateKey: privKey,
		PublicKey:  &privKey.PublicKey,
		KeyID:      "test-introspect-key",
	}

	issuer := "http://localhost:8080"
	clientRepo := &mockClientRepo{
		clients: map[string]*models.OAuthClient{
			"public-client": {ClientID: "public-client", IsPublic: true},
		},
	}
	refreshTokenRepo := &mockRefreshTokenRepo{tokens: map[string]*models.RefreshToken{}}

	// Generate valid access token
	tokenStr, err := crypto.GenerateAccessToken(km, issuer, "target-client", "user-uuid-99", "openid profile email", 15*time.Minute)
	if err != nil {
		t.Fatalf("failed to generate access token: %v", err)
	}

	handler := HandleIntrospect(clientRepo, refreshTokenRepo, km, issuer)

	form := url.Values{}
	form.Set("token", tokenStr)
	form.Set("client_id", "public-client")

	req := httptest.NewRequest(http.MethodPost, "/oauth/introspect", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}

	var resp IntrospectionResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if !resp.Active {
		t.Fatal("expected token to be active: true")
	}
	if resp.Sub != "user-uuid-99" {
		t.Errorf("expected sub=user-uuid-99, got %s", resp.Sub)
	}
	if resp.ClientID != "target-client" {
		t.Errorf("expected client_id=target-client, got %s", resp.ClientID)
	}
	if resp.Scope != "openid profile email" {
		t.Errorf("expected scope='openid profile email', got %s", resp.Scope)
	}
}

func TestHandleIntrospect_ActiveRefreshToken(t *testing.T) {
	privKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	km := &crypto.KeyManager{PrivateKey: privKey, PublicKey: &privKey.PublicKey, KeyID: "test-introspect-key"}
	issuer := "http://localhost:8080"

	clientRepo := &mockClientRepo{
		clients: map[string]*models.OAuthClient{
			"public-client": {ClientID: "public-client", IsPublic: true},
		},
	}

	refreshTokenRepo := &mockRefreshTokenRepo{
		tokens: map[string]*models.RefreshToken{
			"valid-rt-token": {
				Token:     "valid-rt-token",
				ClientID:  "target-client",
				UserID:    "user-uuid-88",
				Scope:     "offline_access openid",
				Revoked:   false,
				ExpiresAt: time.Now().Add(24 * time.Hour),
				CreatedAt: time.Now().Add(-1 * time.Hour),
			},
		},
	}

	handler := HandleIntrospect(clientRepo, refreshTokenRepo, km, issuer)

	form := url.Values{}
	form.Set("token", "valid-rt-token")
	form.Set("token_type_hint", "refresh_token")
	form.Set("client_id", "public-client")

	req := httptest.NewRequest(http.MethodPost, "/oauth/introspect", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}

	var resp IntrospectionResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if !resp.Active {
		t.Fatal("expected refresh token to be active")
	}
	if resp.Sub != "user-uuid-88" {
		t.Errorf("expected sub=user-uuid-88, got %s", resp.Sub)
	}
}

func TestHandleIntrospect_InactiveOrExpiredToken(t *testing.T) {
	privKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	km := &crypto.KeyManager{PrivateKey: privKey, PublicKey: &privKey.PublicKey, KeyID: "test-introspect-key"}
	issuer := "http://localhost:8080"

	clientRepo := &mockClientRepo{
		clients: map[string]*models.OAuthClient{
			"public-client": {ClientID: "public-client", IsPublic: true},
		},
	}

	refreshTokenRepo := &mockRefreshTokenRepo{
		tokens: map[string]*models.RefreshToken{
			"revoked-rt": {
				Token:     "revoked-rt",
				Revoked:   true,
				ExpiresAt: time.Now().Add(24 * time.Hour),
			},
		},
	}

	handler := HandleIntrospect(clientRepo, refreshTokenRepo, km, issuer)

	form := url.Values{}
	form.Set("token", "revoked-rt")
	form.Set("client_id", "public-client")

	req := httptest.NewRequest(http.MethodPost, "/oauth/introspect", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}

	var resp IntrospectionResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if resp.Active {
		t.Fatal("expected revoked token to return active: false")
	}
}
