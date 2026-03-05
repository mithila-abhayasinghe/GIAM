// Package saml will provide SAML 2.0 SSO support as a drop-in AuthProvider.
//
// PLANNED FEATURES:
//   - SP-initiated SSO (redirect binding)
//   - IdP-initiated SSO
//   - Attribute mapping → IAM roles  (e.g. AD groups → roles)
//   - Metadata auto-discovery via IdP metadata URL
//   - Certificate rotation without downtime
//
// USAGE (future):
//
//	samlProvider := saml.NewProvider(saml.Config{
//	    MetadataURL:  "https://your-idp.com/saml/metadata",
//	    EntityID:     "https://your-app.com/saml/metadata",
//	    ACSURL:       "https://your-app.com/saml/acs",
//	    Certificate:  certPEM,
//	    PrivateKey:   keyPEM,
//	})
//	// then register samlProvider as the AuthProvider in main.go
//
// DEPENDENCY: github.com/russellhaering/gosaml2
//
// Because we use hexagonal architecture, plugging this in requires:
//  1. Implement this package (NewProvider, IssueToken, ValidateToken, etc.)
//  2. Register the provider in cmd/server/main.go
//  3. Add SAML-specific routes (/saml/metadata, /saml/acs)
//  4. Zero changes to core domain or services
package saml

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/yourhandle/iam-system/internal/core/domain"
)

var ErrNotImplemented = errors.New("SAML 2.0 is planned but not yet implemented — see adapters/auth/saml")

type Config struct {
	MetadataURL string
	EntityID    string
	ACSURL      string
	Certificate []byte
	PrivateKey  []byte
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
