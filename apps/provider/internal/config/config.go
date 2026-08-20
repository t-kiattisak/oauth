package config

import (
	"os"
)

type Config struct {
	Port              string
	IssuerURL         string
	DatabaseURL       string
	RSAPrivateKeyPath string
	KeyID             string
	CookieSecret      string
}

func Load() *Config {
	return &Config{
		Port:              getEnv("PORT", "8080"),
		IssuerURL:         getEnv("ISSUER_URL", "http://localhost:8080"),
		DatabaseURL:       getEnv("DATABASE_URL", "postgres://postgres:postgrespassword@localhost:5432/goauth_db?sslmode=disable"),
		RSAPrivateKeyPath: getEnv("RSA_PRIVATE_KEY_PATH", "./certs/private.pem"),
		KeyID:             getEnv("KEY_ID", "goauth-rsa-key-2026"),
		CookieSecret:      getEnv("COOKIE_SECRET", "super-secret-cookie-sign-key-32b"),
	}
}

func getEnv(key, defaultVal string) string {
	if val, ok := os.LookupEnv(key); ok && val != "" {
		return val
	}
	return defaultVal
}
