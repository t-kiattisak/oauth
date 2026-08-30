package main

import (
	"context"
	"html/template"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/cors"
	"github.com/kiattisak/oauth-provider/internal/config"
	"github.com/kiattisak/oauth-provider/internal/crypto"
	"github.com/kiattisak/oauth-provider/internal/database"
	"github.com/kiattisak/oauth-provider/internal/handlers"
	customMiddleware "github.com/kiattisak/oauth-provider/internal/middleware"
	"github.com/kiattisak/oauth-provider/internal/repository"
)

func main() {
	cfg := config.Load()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Initialize Database
	dbPool, err := database.NewPool(ctx, cfg.DatabaseURL)
	if err != nil {
		log.Fatalf("❌ Failed to connect to database: %v", err)
	}
	defer dbPool.Close()
	log.Println("✅ Connected to PostgreSQL database")

	// 2. Initialize Repositories
	userRepo := repository.NewUserRepository(dbPool)
	clientRepo := repository.NewClientRepository(dbPool)
	authCodeRepo := repository.NewAuthCodeRepository(dbPool)
	refreshTokenRepo := repository.NewRefreshTokenRepository(dbPool)

	// 3. Load RSA Keys
	km, err := crypto.LoadOrGenerateKeyManager(cfg.RSAPrivateKeyPath, cfg.KeyID)
	if err != nil {
		log.Fatalf("❌ Failed to load RSA Private Key: %v", err)
	}
	log.Printf("✅ Loaded RSA Key Pair (Key ID: %s)", km.KeyID)

	// 4. Parse Web Templates
	tmpl, err := template.ParseGlob("apps/provider/web/*.html")
	if err != nil {
		// Fallback for container directory layout
		tmpl, err = template.ParseGlob("web/*.html")
		if err != nil {
			log.Fatalf("❌ Failed to parse HTML templates: %v", err)
		}
	}

	// 5. Rate Limiter (20 requests/sec with burst of 30)
	authLimiter := customMiddleware.NewIPRateLimiter(20.0, 30)

	// 6. Router & Middleware
	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	r.Use(middleware.RealIP)
	r.Use(middleware.Logger)
	r.Use(middleware.Recoverer)
	r.Use(middleware.Timeout(30 * time.Second))

	r.Use(cors.Handler(cors.Options{
		AllowedOrigins:   []string{"http://localhost:3000", "http://127.0.0.1:3000"},
		AllowedMethods:   []string{"GET", "POST", "OPTIONS"},
		AllowedHeaders:   []string{"Accept", "Authorization", "Content-Type", "X-CSRF-Token"},
		ExposedHeaders:   []string{"Link"},
		AllowCredentials: true,
		MaxAge:           300,
	}))

	// Discovery & JWKS
	r.Get("/.well-known/openid-configuration", handlers.HandleDiscovery(cfg.IssuerURL))
	r.Get("/.well-known/jwks.json", handlers.HandleJWKS(km))

	// OAuth 2.0 & OIDC Endpoints
	r.Get("/oauth/authorize", handlers.HandleAuthorize(clientRepo))
	r.Get("/oauth/login", handlers.HandleLoginPage(clientRepo, tmpl))
	r.With(authLimiter.RateLimit).Post("/oauth/login", handlers.HandleLoginSubmit(userRepo, clientRepo, tmpl))
	r.Get("/oauth/consent", handlers.HandleConsentPage(userRepo, clientRepo, tmpl))
	r.Post("/oauth/consent", handlers.HandleConsentSubmit(authCodeRepo))
	r.With(authLimiter.RateLimit).Post("/oauth/token", handlers.HandleToken(clientRepo, userRepo, authCodeRepo, refreshTokenRepo, km, cfg.IssuerURL))
	r.With(authLimiter.RateLimit).Post("/oauth/revoke", handlers.HandleRevoke(clientRepo, refreshTokenRepo))
	r.With(authLimiter.RateLimit).Post("/oauth/introspect", handlers.HandleIntrospect(clientRepo, refreshTokenRepo, km, cfg.IssuerURL))

	// Health check
	r.Get("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("OK"))
	})

	server := &http.Server{
		Addr:         ":" + cfg.Port,
		Handler:      r,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	go func() {
		log.Printf("🚀 OAuth 2.0 Provider listening on :%s (Issuer: %s)", cfg.Port, cfg.IssuerURL)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("❌ HTTP server error: %v", err)
		}
	}()

	// Graceful shutdown
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit
	log.Println("Shutting down provider server...")

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()

	if err := server.Shutdown(shutdownCtx); err != nil {
		log.Fatalf("Server forced to shutdown: %v", err)
	}
	log.Println("Provider server exiting")
}
