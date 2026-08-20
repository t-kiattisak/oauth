package repository

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/kiattisak/oauth-provider/internal/models"
)

type ClientRepository interface {
	GetByClientID(ctx context.Context, clientID string) (*models.OAuthClient, error)
}

type pgClientRepo struct {
	db *pgxpool.Pool
}

func NewClientRepository(db *pgxpool.Pool) ClientRepository {
	return &pgClientRepo{db: db}
}

func (r *pgClientRepo) GetByClientID(ctx context.Context, clientID string) (*models.OAuthClient, error) {
	query := `
		SELECT id, client_id, client_secret_hash, client_name, redirect_uris, allowed_grant_types, allowed_scopes, is_public, created_at
		FROM oauth_clients
		WHERE client_id = $1
	`
	var c models.OAuthClient
	err := r.db.QueryRow(ctx, query, clientID).Scan(
		&c.ID, &c.ClientID, &c.ClientSecretHash, &c.ClientName, &c.RedirectURIs, &c.AllowedGrantTypes, &c.AllowedScopes, &c.IsPublic, &c.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, errors.New("oauth client not found")
		}
		return nil, err
	}
	return &c, nil
}
