package handlers

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/kiattisak/oauth-provider/internal/crypto"
	"github.com/kiattisak/oauth-provider/internal/repository"
	"golang.org/x/crypto/bcrypt"
)

type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token,omitempty"`
	IDToken      string `json:"id_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
}

func HandleToken(
	clientRepo repository.ClientRepository,
	userRepo repository.UserRepository,
	authCodeRepo repository.AuthCodeRepository,
	refreshTokenRepo repository.RefreshTokenRepository,
	km *crypto.KeyManager,
	issuer string,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			tokenError(w, "invalid_request", "Failed to parse form body", http.StatusBadRequest)
			return
		}

		grantType := r.FormValue("grant_type")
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

		// Authenticate confidential client secret with bcrypt
		if !client.IsPublic {
			if clientSecret == "" || bcrypt.CompareHashAndPassword([]byte(client.ClientSecretHash), []byte(clientSecret)) != nil {
				tokenError(w, "invalid_client", "Client authentication failed", http.StatusUnauthorized)
				return
			}
		}

		switch grantType {
		case "authorization_code":
			code := r.FormValue("code")
			redirectURI := r.FormValue("redirect_uri")
			codeVerifier := r.FormValue("code_verifier")

			if code == "" {
				tokenError(w, "invalid_request", "Missing authorization code", http.StatusBadRequest)
				return
			}

			// Atomic fetch and consume code (single-use)
			authCode, err := authCodeRepo.GetAndConsume(r.Context(), code)
			if err != nil {
				tokenError(w, "invalid_grant", "Authorization code is invalid, expired, or has already been used", http.StatusBadRequest)
				return
			}

			// Validate client ownership
			if authCode.ClientID != client.ClientID {
				tokenError(w, "invalid_grant", "Authorization code was not issued to this client", http.StatusBadRequest)
				return
			}

			// Validate redirect_uri match
			if authCode.RedirectURI != redirectURI {
				tokenError(w, "invalid_grant", "redirect_uri does not match original authorization request", http.StatusBadRequest)
				return
			}

			// Validate PKCE code_verifier (RFC 7636)
			if authCode.CodeChallenge != "" {
				if err := crypto.ValidatePKCE(codeVerifier, authCode.CodeChallenge, authCode.CodeChallengeMethod); err != nil {
					tokenError(w, "invalid_grant", err.Error(), http.StatusBadRequest)
					return
				}
			}

			user, err := userRepo.GetByID(r.Context(), authCode.UserID)
			if err != nil {
				tokenError(w, "invalid_grant", "Associated user not found", http.StatusBadRequest)
				return
			}

			// Generate Access Token (1 hour duration)
			accessToken, err := crypto.GenerateAccessToken(km, issuer, client.ClientID, user.ID, authCode.Scope, 1*time.Hour)
			if err != nil {
				tokenError(w, "server_error", "Failed to generate access token", http.StatusInternalServerError)
				return
			}

			// Generate ID Token if 'openid' scope requested
			var idToken string
			if strings.Contains(authCode.Scope, "openid") {
				idToken, err = crypto.GenerateIDToken(km, issuer, client.ClientID, user.ID, user.Email, user.Name, user.Picture, authCode.Nonce, 1*time.Hour)
				if err != nil {
					tokenError(w, "server_error", "Failed to generate ID token", http.StatusInternalServerError)
					return
				}
			}

			// Generate Refresh Token if 'offline_access' scope requested
			var refreshToken string
			if strings.Contains(authCode.Scope, "offline_access") {
				refreshToken, _ = crypto.GenerateRandomString(40)
				_ = refreshTokenRepo.Save(r.Context(), refreshToken, client.ClientID, user.ID, authCode.Scope, 30*24*time.Hour)
			}

			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Pragma", "no-cache")
			json.NewEncoder(w).Encode(TokenResponse{
				AccessToken:  accessToken,
				TokenType:    "Bearer",
				ExpiresIn:    3600,
				RefreshToken: refreshToken,
				IDToken:      idToken,
				Scope:        authCode.Scope,
			})

		case "refresh_token":
			oldRefreshToken := r.FormValue("refresh_token")
			if oldRefreshToken == "" {
				tokenError(w, "invalid_request", "Missing refresh_token parameter", http.StatusBadRequest)
				return
			}

			// Atomic fetch and revoke
			tokenRecord, err := refreshTokenRepo.GetAndRevoke(r.Context(), oldRefreshToken)
			if err != nil {
				tokenError(w, "invalid_grant", "Refresh token is invalid, expired, or already revoked", http.StatusBadRequest)
				return
			}

			if tokenRecord.ClientID != client.ClientID {
				tokenError(w, "invalid_grant", "Refresh token was not issued to this client", http.StatusBadRequest)
				return
			}

			user, err := userRepo.GetByID(r.Context(), tokenRecord.UserID)
			if err != nil {
				tokenError(w, "invalid_grant", "User not found", http.StatusBadRequest)
				return
			}

			// Generate new Access Token
			accessToken, _ := crypto.GenerateAccessToken(km, issuer, client.ClientID, user.ID, tokenRecord.Scope, 1*time.Hour)

			// Issue new Refresh Token (Token Rotation)
			newRefreshToken, _ := crypto.GenerateRandomString(40)
			_ = refreshTokenRepo.Save(r.Context(), newRefreshToken, client.ClientID, user.ID, tokenRecord.Scope, 30*24*time.Hour)

			var idToken string
			if strings.Contains(tokenRecord.Scope, "openid") {
				idToken, _ = crypto.GenerateIDToken(km, issuer, client.ClientID, user.ID, user.Email, user.Name, user.Picture, "", 1*time.Hour)
			}

			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Pragma", "no-cache")
			json.NewEncoder(w).Encode(TokenResponse{
				AccessToken:  accessToken,
				TokenType:    "Bearer",
				ExpiresIn:    3600,
				RefreshToken: newRefreshToken,
				IDToken:      idToken,
				Scope:        tokenRecord.Scope,
			})

		default:
			tokenError(w, "unsupported_grant_type", "Grant type is not supported", http.StatusBadRequest)
		}
	}
}

func tokenError(w http.ResponseWriter, errCode, desc string, status int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{
		"error":             errCode,
		"error_description": desc,
	})
}
