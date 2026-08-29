package handlers

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/kiattisak/oauth-provider/internal/crypto"
	"github.com/kiattisak/oauth-provider/internal/models"
	"golang.org/x/crypto/bcrypt"
)

func cryptoSha256(s string) string {
	h := sha256.Sum256([]byte(s))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

type mockUserRepo struct {
	users map[string]*models.User
}

func (m *mockUserRepo) GetByID(ctx context.Context, id string) (*models.User, error) {
	u, ok := m.users[id]
	if !ok {
		return nil, errors.New("user not found")
	}
	return u, nil
}

func (m *mockUserRepo) GetByEmail(ctx context.Context, email string) (*models.User, error) {
	for _, u := range m.users {
		if u.Email == email {
			return u, nil
		}
	}
	return nil, errors.New("user not found")
}

type mockAuthCodeRepo struct {
	codes map[string]*models.AuthorizationCode
}

func (m *mockAuthCodeRepo) Save(ctx context.Context, code *models.AuthorizationCode) error {
	m.codes[code.Code] = code
	return nil
}

func (m *mockAuthCodeRepo) GetAndConsume(ctx context.Context, code string) (*models.AuthorizationCode, error) {
	c, ok := m.codes[code]
	if !ok || c.Used || c.ExpiresAt.Before(time.Now()) {
		return nil, errors.New("invalid or expired authorization code")
	}
	c.Used = true
	return c, nil
}

type mockRefreshTokenRepo struct {
	tokens map[string]*models.RefreshToken
}

func (m *mockRefreshTokenRepo) Save(ctx context.Context, token, clientID, userID, scope string, ttl time.Duration) error {
	m.tokens[token] = &models.RefreshToken{
		Token:     token,
		ClientID:  clientID,
		UserID:    userID,
		Scope:     scope,
		Revoked:   false,
		ExpiresAt: time.Now().Add(ttl),
	}
	return nil
}

func (m *mockRefreshTokenRepo) GetAndRevoke(ctx context.Context, token string) (*models.RefreshToken, error) {
	t, ok := m.tokens[token]
	if !ok || t.Revoked || t.ExpiresAt.Before(time.Now()) {
		return nil, errors.New("invalid or expired refresh token")
	}
	t.Revoked = true
	return t, nil
}

func TestHandleToken_AuthorizationCode_PKCE_Success(t *testing.T) {
	privKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	km := &crypto.KeyManager{
		PrivateKey: privKey,
		PublicKey:  &privKey.PublicKey,
		KeyID:      "test-token-key",
	}

	secretHash, _ := bcrypt.GenerateFromPassword([]byte("client-secret-123"), bcrypt.MinCost)
	clientRepo := &mockClientRepo{
		clients: map[string]*models.OAuthClient{
			"test-client": {
				ClientID:         "test-client",
				ClientSecretHash: string(secretHash),
				RedirectURIs:     []string{"http://localhost:3000/callback"},
				IsPublic:         false,
			},
		},
	}

	userRepo := &mockUserRepo{
		users: map[string]*models.User{
			"user-1": {
				ID:            "user-1",
				Email:         "test@example.com",
				Name:          "Test User",
				EmailVerified: true,
			},
		},
	}

	// S256 test verifier & challenge
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	h := cryptoSha256(verifier)
	challenge := h

	authCodeRepo := &mockAuthCodeRepo{
		codes: map[string]*models.AuthorizationCode{
			"valid-auth-code": {
				Code:                "valid-auth-code",
				ClientID:            "test-client",
				UserID:              "user-1",
				RedirectURI:         "http://localhost:3000/callback",
				Scope:               "openid profile email offline_access",
				CodeChallenge:       challenge,
				CodeChallengeMethod: "S256",
				Nonce:               "nonce-123",
				ExpiresAt:           time.Now().Add(5 * time.Minute),
				Used:                false,
			},
		},
	}

	refreshTokenRepo := &mockRefreshTokenRepo{tokens: map[string]*models.RefreshToken{}}

	handler := HandleToken(clientRepo, userRepo, authCodeRepo, refreshTokenRepo, km, "http://localhost:8080")

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("client_id", "test-client")
	form.Set("client_secret", "client-secret-123")
	form.Set("code", "valid-auth-code")
	form.Set("redirect_uri", "http://localhost:3000/callback")
	form.Set("code_verifier", verifier)

	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d. Body: %s", rec.Code, rec.Body.String())
	}

	var resp TokenResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode token response: %v", err)
	}

	if resp.AccessToken == "" {
		t.Error("expected non-empty access_token")
	}
	if resp.IDToken == "" {
		t.Error("expected non-empty id_token")
	}
	if resp.RefreshToken == "" {
		t.Error("expected non-empty refresh_token when offline_access is requested")
	}
	if resp.TokenType != "Bearer" {
		t.Errorf("expected token_type=Bearer, got %s", resp.TokenType)
	}
}

func TestHandleToken_PKCE_VerifierMismatch(t *testing.T) {
	privKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	km := &crypto.KeyManager{
		PrivateKey: privKey,
		PublicKey:  &privKey.PublicKey,
		KeyID:      "test-token-key",
	}

	clientRepo := &mockClientRepo{
		clients: map[string]*models.OAuthClient{
			"public-client": {
				ClientID:     "public-client",
				RedirectURIs: []string{"http://localhost:3000/callback"},
				IsPublic:     true,
			},
		},
	}

	authCodeRepo := &mockAuthCodeRepo{
		codes: map[string]*models.AuthorizationCode{
			"auth-code-2": {
				Code:                "auth-code-2",
				ClientID:            "public-client",
				UserID:              "user-1",
				RedirectURI:         "http://localhost:3000/callback",
				Scope:               "openid",
				CodeChallenge:       cryptoSha256("actual_secret_verifier"),
				CodeChallengeMethod: "S256",
				ExpiresAt:           time.Now().Add(5 * time.Minute),
				Used:                false,
			},
		},
	}

	userRepo := &mockUserRepo{}
	refreshTokenRepo := &mockRefreshTokenRepo{tokens: map[string]*models.RefreshToken{}}

	handler := HandleToken(clientRepo, userRepo, authCodeRepo, refreshTokenRepo, km, "http://localhost:8080")

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("client_id", "public-client")
	form.Set("code", "auth-code-2")
	form.Set("redirect_uri", "http://localhost:3000/callback")
	form.Set("code_verifier", "wrong-code-verifier")

	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("expected 400 Bad Request on PKCE mismatch, got %d", rec.Code)
	}
}

func TestHandleToken_UnsupportedGrantType(t *testing.T) {
	privKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	km := &crypto.KeyManager{PrivateKey: privKey, PublicKey: &privKey.PublicKey, KeyID: "test-token-key"}
	clientRepo := &mockClientRepo{
		clients: map[string]*models.OAuthClient{
			"public-client": {ClientID: "public-client", IsPublic: true},
		},
	}

	handler := HandleToken(clientRepo, &mockUserRepo{}, &mockAuthCodeRepo{}, &mockRefreshTokenRepo{}, km, "http://localhost:8080")

	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("client_id", "public-client")

	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("expected 400 Bad Request for unsupported grant_type, got %d", rec.Code)
	}
}
