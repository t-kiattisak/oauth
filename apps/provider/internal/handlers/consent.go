package handlers

import (
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/kiattisak/oauth-provider/internal/crypto"
	"github.com/kiattisak/oauth-provider/internal/models"
	"github.com/kiattisak/oauth-provider/internal/repository"
)

type ConsentPageData struct {
	UserID              string
	UserName            string
	UserEmail           string
	UserPicture         string
	ClientID            string
	ClientName          string
	RedirectURI         string
	Scope               string
	Scopes              []string
	State               string
	CodeChallenge       string
	CodeChallengeMethod string
	Nonce               string
	DenyURL             string
}

func HandleConsentPage(userRepo repository.UserRepository, clientRepo repository.ClientRepository, tmpl *template.Template) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		userID := r.URL.Query().Get("user_id")
		clientID := r.URL.Query().Get("client_id")
		redirectURI := r.URL.Query().Get("redirect_uri")
		scope := r.URL.Query().Get("scope")
		state := r.URL.Query().Get("state")
		codeChallenge := r.URL.Query().Get("code_challenge")
		codeChallengeMethod := r.URL.Query().Get("code_challenge_method")
		nonce := r.URL.Query().Get("nonce")

		user, err := userRepo.GetByID(r.Context(), userID)
		if err != nil {
			http.Error(w, "User session not found", http.StatusUnauthorized)
			return
		}

		client, err := clientRepo.GetByClientID(r.Context(), clientID)
		if err != nil {
			http.Error(w, "Client not found", http.StatusBadRequest)
			return
		}

		scopeList := strings.Fields(scope)
		if len(scopeList) == 0 {
			scopeList = []string{"openid", "profile", "email"}
		}

		// Deny URL sends error=access_denied back to client callback
		denyRedirect, _ := url.Parse(redirectURI)
		dq := denyRedirect.Query()
		dq.Set("error", "access_denied")
		dq.Set("error_description", "The user denied the authorization request")
		if state != "" {
			dq.Set("state", state)
		}
		denyRedirect.RawQuery = dq.Encode()

		data := ConsentPageData{
			UserID:              user.ID,
			UserName:            user.Name,
			UserEmail:           user.Email,
			UserPicture:         user.Picture,
			ClientID:            client.ClientID,
			ClientName:          client.ClientName,
			RedirectURI:         redirectURI,
			Scope:               scope,
			Scopes:              scopeList,
			State:               state,
			CodeChallenge:       codeChallenge,
			CodeChallengeMethod: codeChallengeMethod,
			Nonce:               nonce,
			DenyURL:             denyRedirect.String(),
		}

		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		tmpl.ExecuteTemplate(w, "consent.html", data)
	}
}

func HandleConsentSubmit(authCodeRepo repository.AuthCodeRepository) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "invalid form body", http.StatusBadRequest)
			return
		}

		decision := r.FormValue("decision")
		userID := r.FormValue("user_id")
		clientID := r.FormValue("client_id")
		redirectURI := r.FormValue("redirect_uri")
		scope := r.FormValue("scope")
		state := r.FormValue("state")
		codeChallenge := r.FormValue("code_challenge")
		codeChallengeMethod := r.FormValue("code_challenge_method")
		nonce := r.FormValue("nonce")

		if decision != "allow" {
			redirectOAuthError(w, r, redirectURI, "access_denied", "User denied authorization", state)
			return
		}

		// Generate cryptographically random 32-byte authorization code
		code, err := crypto.GenerateRandomString(32)
		if err != nil {
			http.Error(w, "failed to generate authorization code", http.StatusInternalServerError)
			return
		}

		authCode := &models.AuthorizationCode{
			Code:                code,
			ClientID:            clientID,
			UserID:              userID,
			RedirectURI:         redirectURI,
			Scope:               scope,
			CodeChallenge:       codeChallenge,
			CodeChallengeMethod: codeChallengeMethod,
			Nonce:               nonce,
			ExpiresAt:           time.Now().Add(5 * time.Minute), // 5 minute TTL
			Used:                false,
		}

		if err := authCodeRepo.Save(r.Context(), authCode); err != nil {
			http.Error(w, "failed to save authorization code", http.StatusInternalServerError)
			return
		}

		u, err := url.Parse(redirectURI)
		if err != nil {
			http.Error(w, "invalid redirect_uri", http.StatusBadRequest)
			return
		}

		q := u.Query()
		q.Set("code", code)
		if state != "" {
			q.Set("state", state)
		}
		u.RawQuery = q.Encode()

		http.Redirect(w, r, u.String(), http.StatusFound)
	}
}
