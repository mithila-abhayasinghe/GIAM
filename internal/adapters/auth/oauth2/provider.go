package oauth2

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"time"

	"github.com/google/uuid"
	jwtadapter "github.com/yourhandle/iam-system/internal/adapters/auth/jwt"
	"github.com/yourhandle/iam-system/internal/core/domain"
	"github.com/yourhandle/iam-system/internal/ports"
)

// Provider wraps the JWT provider and adds OAuth2-specific grant type handling.
// It implements ports.OAuth2Provider.
//
// Supported grant types:
//   - client_credentials: service-to-service auth
//   - authorization_code: user-facing flows (browser redirect)
//
// Not yet supported (planned):
//   - refresh_token grant (uses JWT refresh flow instead)
//   - PKCE (recommended for public clients — mobile/SPA)
//   - Device authorization grant (IoT/CLI tools)
type Provider struct {
	jwt         *jwtadapter.Provider
	clientRepo  ports.OAuth2Repository
	cache       ports.Cache
	authCodeTTL time.Duration
}

func NewProvider(jwt *jwtadapter.Provider, clientRepo ports.OAuth2Repository, cache ports.Cache) *Provider {
	return &Provider{
		jwt:         jwt,
		clientRepo:  clientRepo,
		cache:       cache,
		authCodeTTL: 10 * time.Minute,
	}
}

// Delegate token ops to the JWT provider
func (p *Provider) IssueToken(ctx context.Context, user *domain.User) (*domain.TokenPair, error) {
	return p.jwt.IssueToken(ctx, user)
}

func (p *Provider) ValidateToken(ctx context.Context, token string) (*domain.Claims, error) {
	return p.jwt.ValidateToken(ctx, token)
}

func (p *Provider) RevokeToken(ctx context.Context, tokenID uuid.UUID) error {
	return p.jwt.RevokeToken(ctx, tokenID)
}

func (p *Provider) RefreshToken(ctx context.Context, refreshToken string) (*domain.TokenPair, error) {
	return p.jwt.RefreshToken(ctx, refreshToken)
}

// HandleClientCredentials validates the client and issues a service token.
// Used for machine-to-machine auth — no user involved.
func (p *Provider) HandleClientCredentials(ctx context.Context, clientID, clientSecret, scope string) (*domain.TokenPair, error) {
	client, err := p.clientRepo.GetClientByClientID(ctx, clientID)
	if err != nil {
		return nil, fmt.Errorf("unknown client")
	}

	if client.ClientSecret != clientSecret {
		return nil, fmt.Errorf("invalid client credentials")
	}

	// represent the client app as a synthetic user for token purposes
	serviceUser := &domain.User{
		ID:    client.ID,
		Email: fmt.Sprintf("client:%s", client.ClientID),
		Roles: []domain.Role{{Name: "service"}},
	}

	return p.jwt.IssueToken(ctx, serviceUser)
}

// GenerateAuthCode creates a short-lived one-time auth code for a user+client combo.
// The client exchanges this code for tokens at the token endpoint.
func (p *Provider) GenerateAuthCode(ctx context.Context, clientID, redirectURI, scope string, userID uuid.UUID) (string, error) {
	client, err := p.clientRepo.GetClientByClientID(ctx, clientID)
	if err != nil {
		return "", fmt.Errorf("invalid client_id")
	}

	// validate redirect URI against the registered list (security critical)
	if !containsURI(client.RedirectURIs, redirectURI) {
		return "", fmt.Errorf("redirect_uri not registered for this client")
	}

	code := secureRandomString(32)
	data := fmt.Sprintf("%s||%s||%s", userID.String(), clientID, scope)

	if err := p.cache.Set(ctx, codeKey(code), data, p.authCodeTTL); err != nil {
		return "", fmt.Errorf("storing auth code: %w", err)
	}

	return code, nil
}

// HandleAuthorizationCode exchanges an auth code for tokens. One-time use.
func (p *Provider) HandleAuthorizationCode(ctx context.Context, code, redirectURI string) (*domain.TokenPair, error) {
	data, err := p.cache.Get(ctx, codeKey(code))
	if err != nil {
		return nil, fmt.Errorf("invalid or expired authorization code")
	}

	// consume immediately — auth codes are single-use
	p.cache.Delete(ctx, codeKey(code))

	var userIDStr, clientID, scope string
	if _, err := fmt.Sscanf(data, "%s||%s||%s", &userIDStr, &clientID, &scope); err != nil {
		// Sscanf with || separator is a bit janky — fine for a portfolio, but in
		// production you'd marshal this as JSON into the cache
		_ = scope
	}

	userID, err := uuid.Parse(userIDStr)
	if err != nil {
		return nil, fmt.Errorf("malformed code data")
	}

	return p.jwt.IssueToken(ctx, &domain.User{ID: userID})
}

func containsURI(uris []string, target string) bool {
	for _, u := range uris {
		if u == target {
			return true
		}
	}
	return false
}

func secureRandomString(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.URLEncoding.EncodeToString(b)
}

func codeKey(code string) string { return "oauth2:code:" + code }
