package repository

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/kiattisak/oauth-provider/internal/models"
)

type RefreshTokenRepository interface {
	Save(ctx context.Context, token, clientID, userID, scope string, ttl time.Duration) error
	GetAndRevoke(ctx context.Context, token string) (*models.RefreshToken, error)
	Revoke(ctx context.Context, token string) error
	Get(ctx context.Context, token string) (*models.RefreshToken, error)
}

type pgRefreshTokenRepo struct {
	db *pgxpool.Pool
}

func NewRefreshTokenRepository(db *pgxpool.Pool) RefreshTokenRepository {
	return &pgRefreshTokenRepo{db: db}
}

func (r *pgRefreshTokenRepo) Save(ctx context.Context, token, clientID, userID, scope string, ttl time.Duration) error {
	query := `
		INSERT INTO refresh_tokens (token, client_id, user_id, scope, revoked, expires_at)
		VALUES ($1, $2, $3, $4, FALSE, $5)
	`
	expiresAt := time.Now().Add(ttl)
	_, err := r.db.Exec(ctx, query, token, clientID, userID, scope, expiresAt)
	return err
}

func (r *pgRefreshTokenRepo) GetAndRevoke(ctx context.Context, token string) (*models.RefreshToken, error) {
	// Rotate token: fetch and revoke atomically
	query := `
		UPDATE refresh_tokens
		SET revoked = TRUE
		WHERE token = $1 AND revoked = FALSE AND expires_at > CURRENT_TIMESTAMP
		RETURNING token, client_id, user_id, scope, revoked, expires_at, created_at
	`
	var t models.RefreshToken
	err := r.db.QueryRow(ctx, query, token).Scan(
		&t.Token, &t.ClientID, &t.UserID, &t.Scope, &t.Revoked, &t.ExpiresAt, &t.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, errors.New("invalid, expired or revoked refresh token")
		}
		return nil, err
	}
	return &t, nil
}

func (r *pgRefreshTokenRepo) Revoke(ctx context.Context, token string) error {
	query := `
		UPDATE refresh_tokens
		SET revoked = TRUE
		WHERE token = $1
	`
	_, err := r.db.Exec(ctx, query, token)
	return err
}

func (r *pgRefreshTokenRepo) Get(ctx context.Context, token string) (*models.RefreshToken, error) {
	query := `
		SELECT token, client_id, user_id, scope, revoked, expires_at, created_at
		FROM refresh_tokens
		WHERE token = $1
	`
	var t models.RefreshToken
	err := r.db.QueryRow(ctx, query, token).Scan(
		&t.Token, &t.ClientID, &t.UserID, &t.Scope, &t.Revoked, &t.ExpiresAt, &t.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, errors.New("refresh token not found")
		}
		return nil, err
	}
	return &t, nil
}
