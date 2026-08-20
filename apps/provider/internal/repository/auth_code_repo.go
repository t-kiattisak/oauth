package repository

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/kiattisak/oauth-provider/internal/models"
)

type AuthCodeRepository interface {
	Save(ctx context.Context, code *models.AuthorizationCode) error
	GetAndConsume(ctx context.Context, code string) (*models.AuthorizationCode, error)
}

type pgAuthCodeRepo struct {
	db *pgxpool.Pool
}

func NewAuthCodeRepository(db *pgxpool.Pool) AuthCodeRepository {
	return &pgAuthCodeRepo{db: db}
}

func (r *pgAuthCodeRepo) Save(ctx context.Context, c *models.AuthorizationCode) error {
	query := `
		INSERT INTO authorization_codes (code, client_id, user_id, redirect_uri, scope, code_challenge, code_challenge_method, nonce, expires_at, used)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
	`
	_, err := r.db.Exec(ctx, query,
		c.Code, c.ClientID, c.UserID, c.RedirectURI, c.Scope, c.CodeChallenge, c.CodeChallengeMethod, c.Nonce, c.ExpiresAt, c.Used,
	)
	return err
}

func (r *pgAuthCodeRepo) GetAndConsume(ctx context.Context, code string) (*models.AuthorizationCode, error) {
	// Atomic fetch and mark as used (prevents replay attacks)
	query := `
		UPDATE authorization_codes
		SET used = TRUE
		WHERE code = $1 AND used = FALSE AND expires_at > CURRENT_TIMESTAMP
		RETURNING code, client_id, user_id, redirect_uri, scope, code_challenge, code_challenge_method, COALESCE(nonce, ''), expires_at, used, created_at
	`
	var c models.AuthorizationCode
	err := r.db.QueryRow(ctx, query, code).Scan(
		&c.Code, &c.ClientID, &c.UserID, &c.RedirectURI, &c.Scope, &c.CodeChallenge, &c.CodeChallengeMethod, &c.Nonce, &c.ExpiresAt, &c.Used, &c.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, errors.New("invalid or expired authorization code")
		}
		return nil, err
	}
	return &c, nil
}
