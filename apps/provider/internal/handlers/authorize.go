package handlers

import (
	"fmt"
	"net/http"
	"net/url"

	"github.com/kiattisak/oauth-provider/internal/repository"
)

func HandleAuthorize(clientRepo repository.ClientRepository) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		clientID := r.URL.Query().Get("client_id")
		redirectURI := r.URL.Query().Get("redirect_uri")
		responseType := r.URL.Query().Get("response_type")
		scope := r.URL.Query().Get("scope")
		state := r.URL.Query().Get("state")
		codeChallenge := r.URL.Query().Get("code_challenge")
		codeChallengeMethod := r.URL.Query().Get("code_challenge_method")
		nonce := r.URL.Query().Get("nonce")

		if clientID == "" {
			http.Error(w, "missing client_id", http.StatusBadRequest)
			return
		}

		client, err := clientRepo.GetByClientID(r.Context(), clientID)
		if err != nil {
			http.Error(w, "invalid client_id: client does not exist", http.StatusBadRequest)
			return
		}

		// Strict redirect_uri validation against registered URIs
		if redirectURI == "" || !client.HasRedirectURI(redirectURI) {
			http.Error(w, "invalid or unauthorized redirect_uri", http.StatusBadRequest)
			return
		}

		// RFC 6749 response_type check
		if responseType != "code" {
			redirectOAuthError(w, r, redirectURI, "unsupported_response_type", "Only authorization code flow ('code') is supported", state)
			return
		}

		if codeChallengeMethod == "" && codeChallenge != "" {
			codeChallengeMethod = "S256"
		}

		// Forward to Login page preserving query parameters
		loginURL := fmt.Sprintf("/oauth/login?client_id=%s&redirect_uri=%s&scope=%s&state=%s&code_challenge=%s&code_challenge_method=%s&nonce=%s",
			url.QueryEscape(clientID),
			url.QueryEscape(redirectURI),
			url.QueryEscape(scope),
			url.QueryEscape(state),
			url.QueryEscape(codeChallenge),
			url.QueryEscape(codeChallengeMethod),
			url.QueryEscape(nonce),
		)

		http.Redirect(w, r, loginURL, http.StatusFound)
	}
}

func redirectOAuthError(w http.ResponseWriter, r *http.Request, redirectURI, errCode, desc, state string) {
	u, err := url.Parse(redirectURI)
	if err != nil {
		http.Error(w, "invalid redirect_uri", http.StatusBadRequest)
		return
	}
	q := u.Query()
	q.Set("error", errCode)
	q.Set("error_description", desc)
	if state != "" {
		q.Set("state", state)
	}
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}
