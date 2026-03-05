// Package oidc will provide OpenID Connect support as a drop-in AuthProvider.
//
// PLANNED FEATURES:
//   - Discovery document (/.well-known/openid-configuration)
//   - JWKS endpoint for public key distribution
//   - ID Token issuance alongside access tokens
//   - Userinfo endpoint
//   - Social login: Google, GitHub, Microsoft (each as an OIDC client)
//   - Federated identity linking (same user, multiple IdPs)
//
// USAGE (future):
//
//	oidcProvider := oidc.NewProvider(oidc.Config{
//	    Issuer:       "https://your-app.com",
//	    ClientID:     "google-client-id",
//	    ClientSecret: "google-client-secret",
//	    RedirectURL:  "https://your-app.com/auth/oidc/callback",
//	    Scopes:       []string{"openid", "profile", "email"},
//	})
//
// DEPENDENCY: golang.org/x/oauth2, github.com/coreos/go-oidc/v3
//
// Hexagonal note: same drill as SAML — implement, wire in main.go, done.
package oidc

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/yourhandle/iam-system/internal/core/domain"
)

var ErrNotImplemented = errors.New("OIDC is planned but not yet implemented — see adapters/auth/oidc")

type Config struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	RedirectURL  string
	Scopes       []string
}

type Provider struct {
	cfg Config
}

func NewProvider(cfg Config) *Provider {
	return &Provider{cfg: cfg}
}

func (p *Provider) IssueToken(_ context.Context, _ *domain.User) (*domain.TokenPair, error) {
	return nil, ErrNotImplemented
}

func (p *Provider) ValidateToken(_ context.Context, _ string) (*domain.Claims, error) {
	return nil, ErrNotImplemented
}

func (p *Provider) RevokeToken(_ context.Context, _ uuid.UUID) error {
	return ErrNotImplemented
}

func (p *Provider) RefreshToken(_ context.Context, _ string) (*domain.TokenPair, error) {
	return nil, ErrNotImplemented
}
