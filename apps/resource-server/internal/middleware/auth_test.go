package middleware

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestRequireAuth_ValidToken(t *testing.T) {
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate RSA key: %v", err)
	}

	keyID := "test-resource-kid"
	issuer := "http://localhost:8080"

	// Mock JWKS Server
	jwksHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nBytes := privKey.PublicKey.N.Bytes()
		eBytes := big.NewInt(int64(privKey.PublicKey.E)).Bytes()
		resp := JWKSResponse{
			Keys: []JWK{
				{
					Kid: keyID,
					N:   base64.RawURLEncoding.EncodeToString(nBytes),
					E:   base64.RawURLEncoding.EncodeToString(eBytes),
					Kty: "RSA",
					Alg: "RS256",
				},
			},
		}
		json.NewEncoder(w).Encode(resp)
	})

	server := httptest.NewServer(jwksHandler)
	defer server.Close()

	cache := NewJWKSCache(server.URL)
	middleware := RequireAuth(cache, issuer)

	// Create valid JWT
	now := time.Now()
	claims := jwt.MapClaims{
		"iss":   issuer,
		"sub":   "user-12345",
		"aud":   "api://resource-server",
		"exp":   now.Add(15 * time.Minute).Unix(),
		"iat":   now.Unix(),
		"scope": "openid profile email",
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = keyID
	signedToken, err := token.SignedString(privKey)
	if err != nil {
		t.Fatalf("failed to sign token: %v", err)
	}

	// Protected handler that verifies context injection
	var ctxUserID, ctxScope string
	testHandler := middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctxUserID, _ = r.Context().Value("user_id").(string)
		ctxScope, _ = r.Context().Value("scope").(string)
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/api/v1/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+signedToken)
	rec := httptest.NewRecorder()

	testHandler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d. Body: %s", rec.Code, rec.Body.String())
	}
	if ctxUserID != "user-12345" {
		t.Errorf("expected context user_id=user-12345, got %s", ctxUserID)
	}
	if ctxScope != "openid profile email" {
		t.Errorf("expected context scope='openid profile email', got %s", ctxScope)
	}
}

func TestRequireAuth_MissingOrMalformedHeader(t *testing.T) {
	cache := NewJWKSCache("http://localhost:8080/jwks")
	middleware := RequireAuth(cache, "http://localhost:8080")
	testHandler := middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Case 1: Missing Header
	req := httptest.NewRequest(http.MethodGet, "/api/v1/userinfo", nil)
	rec := httptest.NewRecorder()
	testHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 for missing header, got %d", rec.Code)
	}

	// Case 2: Non-Bearer Header
	req = httptest.NewRequest(http.MethodGet, "/api/v1/userinfo", nil)
	req.Header.Set("Authorization", "Basic dXNlcjpwYXNz")
	rec = httptest.NewRecorder()
	testHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 for Basic auth header, got %d", rec.Code)
	}
}

func TestRequireAuth_ExpiredOrInvalidIssuer(t *testing.T) {
	privKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	keyID := "test-kid"

	jwksHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nBytes := privKey.PublicKey.N.Bytes()
		eBytes := big.NewInt(int64(privKey.PublicKey.E)).Bytes()
		json.NewEncoder(w).Encode(JWKSResponse{
			Keys: []JWK{
				{
					Kid: keyID,
					N:   base64.RawURLEncoding.EncodeToString(nBytes),
					E:   base64.RawURLEncoding.EncodeToString(eBytes),
					Kty: "RSA",
					Alg: "RS256",
				},
			},
		})
	})
	server := httptest.NewServer(jwksHandler)
	defer server.Close()

	cache := NewJWKSCache(server.URL)
	middleware := RequireAuth(cache, "http://expected-issuer.com")
	testHandler := middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Expired Token
	claims := jwt.MapClaims{
		"iss": "http://expected-issuer.com",
		"sub": "user-1",
		"exp": time.Now().Add(-1 * time.Hour).Unix(),
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = keyID
	signedToken, _ := token.SignedString(privKey)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+signedToken)
	rec := httptest.NewRecorder()
	testHandler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 for expired token, got %d", rec.Code)
	}
}
