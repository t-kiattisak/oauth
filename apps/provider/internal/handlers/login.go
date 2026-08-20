package handlers

import (
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strings"

	"github.com/kiattisak/oauth-provider/internal/repository"
	"golang.org/x/crypto/bcrypt"
)

type LoginPageData struct {
	ClientID            string
	ClientName          string
	RedirectURI         string
	Scope               string
	State               string
	CodeChallenge       string
	CodeChallengeMethod string
	Nonce               string
	Email               string
	Error               string
}

func HandleLoginPage(clientRepo repository.ClientRepository, tmpl *template.Template) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		clientID := r.URL.Query().Get("client_id")
		client, err := clientRepo.GetByClientID(r.Context(), clientID)
		clientName := "OAuth Client"
		if err == nil {
			clientName = client.ClientName
		}

		data := LoginPageData{
			ClientID:            clientID,
			ClientName:          clientName,
			RedirectURI:         r.URL.Query().Get("redirect_uri"),
			Scope:               r.URL.Query().Get("scope"),
			State:               r.URL.Query().Get("state"),
			CodeChallenge:       r.URL.Query().Get("code_challenge"),
			CodeChallengeMethod: r.URL.Query().Get("code_challenge_method"),
			Nonce:               r.URL.Query().Get("nonce"),
			Email:               "",
			Error:               r.URL.Query().Get("error"),
		}

		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		tmpl.ExecuteTemplate(w, "login.html", data)
	}
}

func HandleLoginSubmit(userRepo repository.UserRepository, clientRepo repository.ClientRepository, tmpl *template.Template) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "invalid form body", http.StatusBadRequest)
			return
		}

		email := strings.TrimSpace(r.FormValue("email"))
		password := r.FormValue("password")
		clientID := r.FormValue("client_id")
		redirectURI := r.FormValue("redirect_uri")
		scope := r.FormValue("scope")
		state := r.FormValue("state")
		codeChallenge := r.FormValue("code_challenge")
		codeChallengeMethod := r.FormValue("code_challenge_method")
		nonce := r.FormValue("nonce")

		client, err := clientRepo.GetByClientID(r.Context(), clientID)
		clientName := "OAuth Client"
		if err == nil {
			clientName = client.ClientName
		}

		renderError := func(errMsg string) {
			data := LoginPageData{
				ClientID:            clientID,
				ClientName:          clientName,
				RedirectURI:         redirectURI,
				Scope:               scope,
				State:               state,
				CodeChallenge:       codeChallenge,
				CodeChallengeMethod: codeChallengeMethod,
				Nonce:               nonce,
				Email:               email,
				Error:               errMsg,
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusUnauthorized)
			tmpl.ExecuteTemplate(w, "login.html", data)
		}

		user, err := userRepo.GetByEmail(r.Context(), email)
		if err != nil {
			renderError("Invalid email or password")
			return
		}

		if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(password)); err != nil {
			renderError("Invalid email or password")
			return
		}

		// Login Successful -> Redirect to Consent Page with user context
		consentURL := fmt.Sprintf("/oauth/consent?user_id=%s&client_id=%s&redirect_uri=%s&scope=%s&state=%s&code_challenge=%s&code_challenge_method=%s&nonce=%s",
			url.QueryEscape(user.ID),
			url.QueryEscape(clientID),
			url.QueryEscape(redirectURI),
			url.QueryEscape(scope),
			url.QueryEscape(state),
			url.QueryEscape(codeChallenge),
			url.QueryEscape(codeChallengeMethod),
			url.QueryEscape(nonce),
		)

		http.Redirect(w, r, consentURL, http.StatusFound)
	}
}
