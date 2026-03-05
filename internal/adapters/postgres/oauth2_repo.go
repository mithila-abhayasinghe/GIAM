package postgres

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/lib/pq"
	"github.com/yourhandle/iam-system/internal/core/domain"
)

type OAuth2Repo struct {
	db *pgxpool.Pool
}

func NewOAuth2Repo(db *pgxpool.Pool) *OAuth2Repo {
	return &OAuth2Repo{db: db}
}

func (r *OAuth2Repo) CreateClient(ctx context.Context, client *domain.OAuth2Client) error {
	_, err := r.db.Exec(ctx, `
		INSERT INTO oauth2_clients (id, client_id, client_secret, name, redirect_uris, scopes, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
	`, client.ID, client.ClientID, client.ClientSecret, client.Name,
		pq.Array(client.RedirectURIs), pq.Array(client.Scopes), client.CreatedAt)

	if err != nil {
		return fmt.Errorf("insert oauth2 client: %w", err)
	}
	return nil
}

func (r *OAuth2Repo) GetClientByClientID(ctx context.Context, clientID string) (*domain.OAuth2Client, error) {
	client := &domain.OAuth2Client{}
	err := r.db.QueryRow(ctx, `
		SELECT id, client_id, client_secret, name, redirect_uris, scopes, created_at
		FROM oauth2_clients WHERE client_id=$1
	`, clientID).Scan(
		&client.ID, &client.ClientID, &client.ClientSecret, &client.Name,
		pq.Array(&client.RedirectURIs), pq.Array(&client.Scopes), &client.CreatedAt,
	)
	if err != nil {
		return nil, fmt.Errorf("get oauth2 client: %w", err)
	}
	return client, nil
}
