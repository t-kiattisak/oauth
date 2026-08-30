package handlers

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/kiattisak/oauth-provider/internal/models"
	"golang.org/x/crypto/bcrypt"
)

func (m *mockRefreshTokenRepo) Revoke(ctx context.Context, token string) error {
	if t, ok := m.tokens[token]; ok {
		t.Revoked = true
	}
	return nil
}

func (m *mockRefreshTokenRepo) Get(ctx context.Context, token string) (*models.RefreshToken, error) {
	if t, ok := m.tokens[token]; ok {
		return t, nil
	}
	return nil, errors.New("refresh token not found")
}

func TestHandleRevoke_Success(t *testing.T) {
	secretHash, _ := bcrypt.GenerateFromPassword([]byte("secret123"), bcrypt.MinCost)
	clientRepo := &mockClientRepo{
		clients: map[string]*models.OAuthClient{
			"client-1": {
				ClientID:         "client-1",
				ClientSecretHash: string(secretHash),
				IsPublic:         false,
			},
		},
	}

	refreshTokenRepo := &mockRefreshTokenRepo{
		tokens: map[string]*models.RefreshToken{
			"rt-to-revoke": {
				Token:     "rt-to-revoke",
				ClientID:  "client-1",
				UserID:    "user-1",
				Revoked:   false,
				ExpiresAt: time.Now().Add(24 * time.Hour),
			},
		},
	}

	handler := HandleRevoke(clientRepo, refreshTokenRepo)

	form := url.Values{}
	form.Set("token", "rt-to-revoke")
	form.Set("token_type_hint", "refresh_token")
	form.Set("client_id", "client-1")
	form.Set("client_secret", "secret123")

	req := httptest.NewRequest(http.MethodPost, "/oauth/revoke", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK on revocation, got %d. Body: %s", rec.Code, rec.Body.String())
	}

	if !refreshTokenRepo.tokens["rt-to-revoke"].Revoked {
		t.Fatal("expected refresh token to be marked revoked")
	}
}

func TestHandleRevoke_UnknownToken_Returns200(t *testing.T) {
	clientRepo := &mockClientRepo{
		clients: map[string]*models.OAuthClient{
			"public-client": {ClientID: "public-client", IsPublic: true},
		},
	}
	refreshTokenRepo := &mockRefreshTokenRepo{tokens: map[string]*models.RefreshToken{}}

	handler := HandleRevoke(clientRepo, refreshTokenRepo)

	form := url.Values{}
	form.Set("token", "non-existent-token")
	form.Set("client_id", "public-client")

	req := httptest.NewRequest(http.MethodPost, "/oauth/revoke", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	// RFC 7009 Section 2.2: MUST return 200 even if token was invalid
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for unknown token revocation per RFC 7009, got %d", rec.Code)
	}
}

func TestHandleRevoke_InvalidClient(t *testing.T) {
	clientRepo := &mockClientRepo{clients: map[string]*models.OAuthClient{}}
	refreshTokenRepo := &mockRefreshTokenRepo{tokens: map[string]*models.RefreshToken{}}

	handler := HandleRevoke(clientRepo, refreshTokenRepo)

	form := url.Values{}
	form.Set("token", "any-token")
	form.Set("client_id", "invalid-client")

	req := httptest.NewRequest(http.MethodPost, "/oauth/revoke", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized for invalid client, got %d", rec.Code)
	}
}
