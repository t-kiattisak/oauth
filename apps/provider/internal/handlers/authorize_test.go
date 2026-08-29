package handlers

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/kiattisak/oauth-provider/internal/models"
)

type mockClientRepo struct {
	clients map[string]*models.OAuthClient
}

func (m *mockClientRepo) GetByClientID(ctx context.Context, clientID string) (*models.OAuthClient, error) {
	c, ok := m.clients[clientID]
	if !ok {
		return nil, errors.New("client not found")
	}
	return c, nil
}

func TestHandleAuthorize_ValidRequest(t *testing.T) {
	mockRepo := &mockClientRepo{
		clients: map[string]*models.OAuthClient{
			"valid-client": {
				ClientID:     "valid-client",
				RedirectURIs: []string{"http://localhost:3000/api/auth/callback/goauth"},
				IsPublic:     true,
			},
		},
	}

	handler := HandleAuthorize(mockRepo)

	reqURL := "/oauth/authorize?client_id=valid-client&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fapi%2Fauth%2Fcallback%2Fgoauth&response_type=code&scope=openid+profile&state=state123&code_challenge=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk&code_challenge_method=S256"
	req := httptest.NewRequest(http.MethodGet, reqURL, nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("expected 302 redirect to login, got status %d", rec.Code)
	}

	loc := rec.Header().Get("Location")
	if loc == "" {
		t.Fatal("expected Location header in redirect")
	}

	parsedLoc, err := url.Parse(loc)
	if err != nil {
		t.Fatalf("failed to parse redirect location: %v", err)
	}

	if parsedLoc.Path != "/oauth/login" {
		t.Errorf("expected redirect to /oauth/login, got %s", parsedLoc.Path)
	}

	q := parsedLoc.Query()
	if q.Get("client_id") != "valid-client" {
		t.Errorf("expected client_id=valid-client, got %s", q.Get("client_id"))
	}
	if q.Get("code_challenge_method") != "S256" {
		t.Errorf("expected code_challenge_method=S256, got %s", q.Get("code_challenge_method"))
	}
}

func TestHandleAuthorize_MissingClientID(t *testing.T) {
	mockRepo := &mockClientRepo{clients: map[string]*models.OAuthClient{}}
	handler := HandleAuthorize(mockRepo)

	req := httptest.NewRequest(http.MethodGet, "/oauth/authorize", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("expected status 400 for missing client_id, got %d", rec.Code)
	}
}

func TestHandleAuthorize_InvalidRedirectURI(t *testing.T) {
	mockRepo := &mockClientRepo{
		clients: map[string]*models.OAuthClient{
			"valid-client": {
				ClientID:     "valid-client",
				RedirectURIs: []string{"http://localhost:3000/callback"},
			},
		},
	}

	handler := HandleAuthorize(mockRepo)

	reqURL := "/oauth/authorize?client_id=valid-client&redirect_uri=http%3A%2F%2Fattacker.com%2Fcallback&response_type=code"
	req := httptest.NewRequest(http.MethodGet, reqURL, nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("expected status 400 for unauthorized redirect_uri, got %d", rec.Code)
	}
}

func TestHandleAuthorize_UnsupportedResponseType(t *testing.T) {
	mockRepo := &mockClientRepo{
		clients: map[string]*models.OAuthClient{
			"valid-client": {
				ClientID:     "valid-client",
				RedirectURIs: []string{"http://localhost:3000/callback"},
			},
		},
	}

	handler := HandleAuthorize(mockRepo)

	reqURL := "/oauth/authorize?client_id=valid-client&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback&response_type=token&state=xyz"
	req := httptest.NewRequest(http.MethodGet, reqURL, nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("expected 302 redirect for OAuth error, got %d", rec.Code)
	}

	loc := rec.Header().Get("Location")
	parsedLoc, _ := url.Parse(loc)
	if parsedLoc.Query().Get("error") != "unsupported_response_type" {
		t.Errorf("expected error=unsupported_response_type, got %s", parsedLoc.Query().Get("error"))
	}
}
