package crypto

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
)

// ValidatePKCE verifies code_verifier against code_challenge according to RFC 7636
func ValidatePKCE(codeVerifier, codeChallenge, method string) error {
	if codeChallenge == "" {
		return nil
	}

	if codeVerifier == "" {
		return errors.New("code_verifier is required when code_challenge was provided")
	}

	switch method {
	case "S256", "":
		h := sha256.Sum256([]byte(codeVerifier))
		computedChallenge := base64.RawURLEncoding.EncodeToString(h[:])

		if subtle.ConstantTimeCompare([]byte(computedChallenge), []byte(codeChallenge)) != 1 {
			return errors.New("invalid code_verifier: hash mismatch (S256)")
		}
		return nil

	case "plain":
		if subtle.ConstantTimeCompare([]byte(codeVerifier), []byte(codeChallenge)) != 1 {
			return errors.New("invalid code_verifier: plain mismatch")
		}
		return nil

	default:
		return errors.New("unsupported code_challenge_method: must be S256 or plain")
	}
}
