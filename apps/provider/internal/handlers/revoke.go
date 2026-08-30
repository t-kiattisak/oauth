package handlers

import (
	"net/http"

	"github.com/kiattisak/oauth-provider/internal/repository"
	"golang.org/x/crypto/bcrypt"
)

// HandleRevoke implements RFC 7009 OAuth 2.0 Token Revocation
func HandleRevoke(
	clientRepo repository.ClientRepository,
	refreshTokenRepo repository.RefreshTokenRepository,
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

		// RFC 7009 Section 2.1: Revoke the token
		// If token is found in refresh_tokens, revoke it.
		// Note: RFC 7009 Section 2.2 requires returning HTTP 200 even if the token does not exist or was already revoked.
		_ = refreshTokenRepo.Revoke(r.Context(), token)

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("{}"))
	}
}
