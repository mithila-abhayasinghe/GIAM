package jwt

import (
	"context"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/yourhandle/iam-system/internal/core/domain"
	"github.com/yourhandle/iam-system/internal/ports"
)

type jwtClaims struct {
	UserID  uuid.UUID `json:"user_id"`
	Email   string    `json:"email"`
	Roles   []string  `json:"roles"`
	TokenID uuid.UUID `json:"token_id"`
	jwt.RegisteredClaims
}

// Provider is the JWT implementation of ports.AuthProvider.
// Tokens are HMAC-signed (HS256). RS256 migration is straightforward
// — swap the signing key type and update the keyFunc.
type Provider struct {
	secret          []byte
	accessTokenTTL  time.Duration
	refreshTokenTTL time.Duration
	cache           ports.Cache
}

func NewProvider(secret string, cache ports.Cache) *Provider {
	return &Provider{
		secret:          []byte(secret),
		accessTokenTTL:  15 * time.Minute,
		refreshTokenTTL: 7 * 24 * time.Hour,
		cache:           cache,
	}
}

func (p *Provider) IssueToken(ctx context.Context, user *domain.User) (*domain.TokenPair, error) {
	roleNames := make([]string, 0, len(user.Roles))
	for _, r := range user.Roles {
		roleNames = append(roleNames, r.Name)
	}

	tokenID := uuid.New()
	now := time.Now()

	accessToken, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwtClaims{
		UserID:  user.ID,
		Email:   user.Email,
		Roles:   roleNames,
		TokenID: tokenID,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(now.Add(p.accessTokenTTL)),
			IssuedAt:  jwt.NewNumericDate(now),
			Subject:   user.ID.String(),
			Issuer:    "iam-system",
		},
	}).SignedString(p.secret)
	if err != nil {
		return nil, fmt.Errorf("signing access token: %w", err)
	}

	refreshID := uuid.New()
	refreshToken, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwtClaims{
		UserID:  user.ID,
		Email:   user.Email,
		TokenID: refreshID,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(now.Add(p.refreshTokenTTL)),
			IssuedAt:  jwt.NewNumericDate(now),
			Subject:   user.ID.String(),
			Issuer:    "iam-system",
		},
	}).SignedString(p.secret)
	if err != nil {
		return nil, fmt.Errorf("signing refresh token: %w", err)
	}

	// store refresh token ID so we can validate and rotate it
	if err := p.cache.Set(ctx, refreshKey(refreshID), user.ID.String(), p.refreshTokenTTL); err != nil {
		return nil, fmt.Errorf("caching refresh token: %w", err)
	}

	return &domain.TokenPair{
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
		TokenType:    "Bearer",
		ExpiresIn:    int64(p.accessTokenTTL.Seconds()),
	}, nil
}

func (p *Provider) ValidateToken(ctx context.Context, tokenStr string) (*domain.Claims, error) {
	token, err := jwt.ParseWithClaims(tokenStr, &jwtClaims{}, func(t *jwt.Token) (interface{}, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
		}
		return p.secret, nil
	})
	if err != nil || !token.Valid {
		return nil, fmt.Errorf("invalid token: %w", err)
	}

	c, ok := token.Claims.(*jwtClaims)
	if !ok {
		return nil, fmt.Errorf("malformed token claims")
	}

	// check revocation blacklist
	revoked, _ := p.cache.Exists(ctx, revokedKey(c.TokenID))
	if revoked {
		return nil, fmt.Errorf("token has been revoked")
	}

	return &domain.Claims{
		UserID:  c.UserID,
		Email:   c.Email,
		Roles:   c.Roles,
		TokenID: c.TokenID,
	}, nil
}

func (p *Provider) RevokeToken(ctx context.Context, tokenID uuid.UUID) error {
	// blacklist until the access token TTL would have expired anyway
	return p.cache.Set(ctx, revokedKey(tokenID), "1", p.accessTokenTTL)
}

func (p *Provider) RefreshToken(ctx context.Context, refreshTokenStr string) (*domain.TokenPair, error) {
	token, err := jwt.ParseWithClaims(refreshTokenStr, &jwtClaims{}, func(t *jwt.Token) (interface{}, error) {
		return p.secret, nil
	})
	if err != nil || !token.Valid {
		return nil, fmt.Errorf("invalid refresh token")
	}

	c, ok := token.Claims.(*jwtClaims)
	if !ok {
		return nil, fmt.Errorf("malformed refresh token claims")
	}

	exists, err := p.cache.Exists(ctx, refreshKey(c.TokenID))
	if err != nil || !exists {
		return nil, fmt.Errorf("refresh token expired or already used")
	}

	// rotate — delete old refresh token, issue a fresh pair
	p.cache.Delete(ctx, refreshKey(c.TokenID))

	return p.IssueToken(ctx, &domain.User{
		ID:    c.UserID,
		Email: c.Email,
	})
}

func refreshKey(id uuid.UUID) string { return "refresh:" + id.String() }
func revokedKey(id uuid.UUID) string { return "revoked:" + id.String() }
