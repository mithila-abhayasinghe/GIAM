package ports

import (
	"context"

	"github.com/google/uuid"
	"github.com/yourhandle/iam-system/internal/core/domain"
)

// AuthProvider is the primary port for authentication protocols.
//
// This is the heart of the hexagonal design. The core domain doesn't care
// whether we're using JWT, OAuth2, SAML, or OIDC — it just calls this interface.
//
// Currently implemented:
//   - JWT/Bearer (adapters/auth/jwt)
//   - OAuth2 client_credentials + authorization_code (adapters/auth/oauth2)
//
// Planned extensions (stubs exist, see adapters/auth/):
//   - SAML 2.0 — enterprise IdP federation (Okta, Azure AD, ADFS)
//   - OIDC — OpenID Connect for social/enterprise login
//
// To add a new protocol: implement this interface, wire it up in cmd/server/main.go.
// Zero changes needed in core services.
type AuthProvider interface {
	IssueToken(ctx context.Context, user *domain.User) (*domain.TokenPair, error)
	ValidateToken(ctx context.Context, token string) (*domain.Claims, error)
	RevokeToken(ctx context.Context, tokenID uuid.UUID) error
	RefreshToken(ctx context.Context, refreshToken string) (*domain.TokenPair, error)
}

// OAuth2Provider extends AuthProvider with OAuth2-specific flows.
// The base AuthProvider handles token ops; this adds the grant type handlers.
type OAuth2Provider interface {
	AuthProvider
	HandleClientCredentials(ctx context.Context, clientID, clientSecret, scope string) (*domain.TokenPair, error)
	HandleAuthorizationCode(ctx context.Context, code, redirectURI string) (*domain.TokenPair, error)
	GenerateAuthCode(ctx context.Context, clientID, redirectURI, scope string, userID uuid.UUID) (string, error)
}
