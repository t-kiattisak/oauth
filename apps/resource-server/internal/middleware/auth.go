package middleware

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type JWK struct {
	Kid string `json:"kid"`
	N   string `json:"n"`
	E   string `json:"e"`
	Kty string `json:"kty"`
	Alg string `json:"alg"`
}

type JWKSResponse struct {
	Keys []JWK `json:"keys"`
}

type JWKSCache struct {
	jwksURL    string
	keys       map[string]*rsa.PublicKey
	lastFetch  time.Time
	mu         sync.RWMutex
	cacheTTL   time.Duration
	httpClient *http.Client
}

func NewJWKSCache(jwksURL string) *JWKSCache {
	return &JWKSCache{
		jwksURL:    jwksURL,
		keys:       make(map[string]*rsa.PublicKey),
		cacheTTL:   5 * time.Minute,
		httpClient: &http.Client{Timeout: 5 * time.Second},
	}
}

func (c *JWKSCache) GetKey(kid string) (*rsa.PublicKey, error) {
	c.mu.RLock()
	key, exists := c.keys[kid]
	fresh := time.Since(c.lastFetch) < c.cacheTTL
	c.mu.RUnlock()

	if exists && fresh {
		return key, nil
	}

	// Fetch from remote
	if err := c.refresh(); err != nil {
		if exists {
			return key, nil // Fallback to stale key if network error
		}
		return nil, err
	}

	c.mu.RLock()
	defer c.mu.RUnlock()
	key, exists = c.keys[kid]
	if !exists {
		return nil, fmt.Errorf("public key with kid '%s' not found in JWKS", kid)
	}
	return key, nil
}

func (c *JWKSCache) refresh() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	resp, err := c.httpClient.Get(c.jwksURL)
	if err != nil {
		return fmt.Errorf("failed to fetch JWKS from %s: %w", c.jwksURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status code %d fetching JWKS", resp.StatusCode)
	}

	var jwks JWKSResponse
	if err := json.NewDecoder(resp.Body).Decode(&jwks); err != nil {
		return fmt.Errorf("failed to decode JWKS response: %w", err)
	}

	newKeys := make(map[string]*rsa.PublicKey)
	for _, jwk := range jwks.Keys {
		if jwk.Kty != "RSA" {
			continue
		}

		nBytes, err := base64.RawURLEncoding.DecodeString(jwk.N)
		if err != nil {
			continue
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(jwk.E)
		if err != nil {
			continue
		}

		var eVal int
		for _, b := range eBytes {
			eVal = (eVal << 8) | int(b)
		}

		pubKey := &rsa.PublicKey{
			N: new(big.Int).SetBytes(nBytes),
			E: eVal,
		}

		newKeys[jwk.Kid] = pubKey
	}

	c.keys = newKeys
	c.lastFetch = time.Now()
	return nil
}

func RequireAuth(jwksCache *JWKSCache, expectedIssuer string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authHeader := r.Header.Get("Authorization")
			if authHeader == "" || !strings.HasPrefix(authHeader, "Bearer ") {
				http.Error(w, `{"error":"unauthorized","error_description":"Missing or invalid Authorization header"}`, http.StatusUnauthorized)
				return
			}

			rawToken := strings.TrimPrefix(authHeader, "Bearer ")

			token, err := jwt.Parse(rawToken, func(t *jwt.Token) (interface{}, error) {
				if _, ok := t.Method.(*jwt.SigningMethodRSA); !ok {
					return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
				}

				kid, ok := t.Header["kid"].(string)
				if !ok || kid == "" {
					return nil, errors.New("missing 'kid' in token header")
				}

				return jwksCache.GetKey(kid)
			}, jwt.WithIssuer(expectedIssuer))

			if err != nil || !token.Valid {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				json.NewEncoder(w).Encode(map[string]string{
					"error":             "invalid_token",
					"error_description": "Token verification failed: " + err.Error(),
				})
				return
			}

			claims, ok := token.Claims.(jwt.MapClaims)
			if !ok {
				http.Error(w, `{"error":"invalid_token"}`, http.StatusUnauthorized)
				return
			}

			ctx := context.WithValue(r.Context(), "user_id", claims["sub"])
			ctx = context.WithValue(ctx, "scope", claims["scope"])
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}
