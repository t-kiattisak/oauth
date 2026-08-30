package handlers

import (
	"encoding/json"
	"net/http"

	"github.com/kiattisak/oauth-provider/internal/crypto"
)

type OpenIDConfig struct {
	Issuer                                    string   `json:"issuer"`
	AuthorizationEndpoint                     string   `json:"authorization_endpoint"`
	TokenEndpoint                             string   `json:"token_endpoint"`
	UserinfoEndpoint                          string   `json:"userinfo_endpoint"`
	JwksURI                                   string   `json:"jwks_uri"`
	RevocationEndpoint                        string   `json:"revocation_endpoint"`
	IntrospectionEndpoint                     string   `json:"introspection_endpoint"`
	ResponseTypesSupported                    []string `json:"response_types_supported"`
	SubjectTypesSupported                     []string `json:"subject_types_supported"`
	IDTokenSigningAlgValuesSupported          []string `json:"id_token_signing_alg_values_supported"`
	ScopesSupported                           []string `json:"scopes_supported"`
	TokenEndpointAuthMethodsSupported         []string `json:"token_endpoint_auth_methods_supported"`
	RevocationEndpointAuthMethodsSupported    []string `json:"revocation_endpoint_auth_methods_supported"`
	IntrospectionEndpointAuthMethodsSupported []string `json:"introspection_endpoint_auth_methods_supported"`
	CodeChallengeMethodsSupported             []string `json:"code_challenge_methods_supported"`
	GrantTypesSupported                       []string `json:"grant_types_supported"`
}

func HandleDiscovery(issuerURL string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cfg := OpenIDConfig{
			Issuer:                                    issuerURL,
			AuthorizationEndpoint:                     issuerURL + "/oauth/authorize",
			TokenEndpoint:                             issuerURL + "/oauth/token",
			UserinfoEndpoint:                          "http://localhost:8081/api/v1/userinfo",
			JwksURI:                                   issuerURL + "/.well-known/jwks.json",
			RevocationEndpoint:                        issuerURL + "/oauth/revoke",
			IntrospectionEndpoint:                     issuerURL + "/oauth/introspect",
			ResponseTypesSupported:                    []string{"code"},
			SubjectTypesSupported:                     []string{"public"},
			IDTokenSigningAlgValuesSupported:          []string{"RS256"},
			ScopesSupported:                           []string{"openid", "profile", "email", "offline_access"},
			TokenEndpointAuthMethodsSupported:         []string{"client_secret_basic", "client_secret_post", "none"},
			RevocationEndpointAuthMethodsSupported:    []string{"client_secret_basic", "client_secret_post", "none"},
			IntrospectionEndpointAuthMethodsSupported: []string{"client_secret_basic", "client_secret_post", "none"},
			CodeChallengeMethodsSupported:             []string{"S256", "plain"},
			GrantTypesSupported:                       []string{"authorization_code", "refresh_token"},
		}

		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Access-Control-Allow-Origin", "*")
		json.NewEncoder(w).Encode(cfg)
	}
}

func HandleJWKS(km *crypto.KeyManager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		jwks := km.GetJWKS()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Access-Control-Allow-Origin", "*")
		json.NewEncoder(w).Encode(jwks)
	}
}
