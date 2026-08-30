package handlers

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kiattisak/oauth-provider/internal/crypto"
	"github.com/kiattisak/oauth-provider/internal/repository"
	"golang.org/x/crypto/bcrypt"
)

type IntrospectionResponse struct {
	Active    bool   `json:"active"`
	Scope     string `json:"scope,omitempty"`
	ClientID  string `json:"client_id,omitempty"`
	Sub       string `json:"sub,omitempty"`
	Exp       int64  `json:"exp,omitempty"`
	Iat       int64  `json:"iat,omitempty"`
	Iss       string `json:"iss,omitempty"`
	TokenType string `json:"token_type,omitempty"`
}

// HandleIntrospect implements RFC 7662 OAuth 2.0 Token Introspection
func HandleIntrospect(
	clientRepo repository.ClientRepository,
	refreshTokenRepo repository.RefreshTokenRepository,
	km *crypto.KeyManager,
	issuer string,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			tokenError(w, "invalid_request", "Failed to parse form body", http.StatusBadRequest)
			return
		}

		token := r.FormValue("token")
		if token == "" {
			tokenError(w, "invalid_request", "Missing required parameter 'token'", http.StatusBadRequest)
			return
		}

		// Authenticate Client (Basic Auth or Form Post)
		clientID, clientSecret, hasBasicAuth := r.BasicAuth()
		if !hasBasicAuth {
			clientID = r.FormValue("client_id")
			clientSecret = r.FormValue("client_secret")
		}

		if clientID == "" {
			tokenError(w, "invalid_client", "Missing client_id", http.StatusUnauthorized)
			return
		}

		client, err := clientRepo.GetByClientID(r.Context(), clientID)
		if err != nil {
			tokenError(w, "invalid_client", "Client not found", http.StatusUnauthorized)
			return
		}

		if !client.IsPublic {
			if clientSecret == "" || bcrypt.CompareHashAndPassword([]byte(client.ClientSecretHash), []byte(clientSecret)) != nil {
				tokenError(w, "invalid_client", "Client authentication failed", http.StatusUnauthorized)
				return
			}
		}

		tokenTypeHint := r.FormValue("token_type_hint")
		w.Header().Set("Content-Type", "application/json")

		// 1. Try Refresh Token lookup if hint is refresh_token or as fallback
		if tokenTypeHint == "refresh_token" {
			if inspectRefreshToken(w, r, refreshTokenRepo, token) {
				return
			}
		}

		// 2. Try JWT Access Token parsing
		parsedToken, err := jwt.ParseWithClaims(token, &crypto.TokenClaims{}, func(t *jwt.Token) (interface{}, error) {
			if _, ok := t.Method.(*jwt.SigningMethodRSA); !ok {
				return nil, jwt.ErrSignatureInvalid
			}
			return km.PublicKey, nil
		})

		if err == nil && parsedToken.Valid {
			if claims, ok := parsedToken.Claims.(*crypto.TokenClaims); ok {
				exp := int64(0)
				if claims.ExpiresAt != nil {
					exp = claims.ExpiresAt.Unix()
				}
				iat := int64(0)
				if claims.IssuedAt != nil {
					iat = claims.IssuedAt.Unix()
				}

				resp := IntrospectionResponse{
					Active:    true,
					Scope:     claims.Scope,
					ClientID:  claims.ClientID,
					Sub:       claims.Subject,
					Exp:       exp,
					Iat:       iat,
					Iss:       claims.Issuer,
					TokenType: "Bearer",
				}
				json.NewEncoder(w).Encode(resp)
				return
			}
		}

		// 3. If hint was not refresh_token, try refresh_token before declaring inactive
		if tokenTypeHint != "refresh_token" {
			if inspectRefreshToken(w, r, refreshTokenRepo, token) {
				return
			}
		}

		// RFC 7662: Inactive or invalid tokens must return {"active": false} with 200 OK
		json.NewEncoder(w).Encode(IntrospectionResponse{Active: false})
	}
}

func inspectRefreshToken(w http.ResponseWriter, r *http.Request, repo repository.RefreshTokenRepository, token string) bool {
	rt, err := repo.Get(r.Context(), token)
	if err == nil && rt != nil && !rt.Revoked && rt.ExpiresAt.After(time.Now()) {
		resp := IntrospectionResponse{
			Active:    true,
			Scope:     rt.Scope,
			ClientID:  rt.ClientID,
			Sub:       rt.UserID,
			Exp:       rt.ExpiresAt.Unix(),
			Iat:       rt.CreatedAt.Unix(),
			TokenType: "Bearer",
		}
		json.NewEncoder(w).Encode(resp)
		return true
	}
	return false
}
