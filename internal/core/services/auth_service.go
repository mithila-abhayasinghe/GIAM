package services

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/yourhandle/iam-system/internal/core/domain"
	"github.com/yourhandle/iam-system/internal/ports"
	"golang.org/x/crypto/bcrypt"
)

var (
	ErrInvalidCredentials = errors.New("invalid email or password")
	ErrUserNotFound       = errors.New("user not found")
	ErrUserAlreadyExists  = errors.New("user with that email already exists")
	ErrUserInactive       = errors.New("account is deactivated")
)

type AuthService struct {
	userRepo     ports.UserRepository
	authProvider ports.AuthProvider
	auditSvc     *AuditService
	cache        ports.Cache
}

func NewAuthService(
	userRepo ports.UserRepository,
	authProvider ports.AuthProvider,
	auditSvc *AuditService,
	cache ports.Cache,
) *AuthService {
	return &AuthService{
		userRepo:     userRepo,
		authProvider: authProvider,
		auditSvc:     auditSvc,
		cache:        cache,
	}
}

func (s *AuthService) Register(ctx context.Context, req domain.CreateUserRequest) (*domain.User, error) {
	existing, _ := s.userRepo.GetByEmail(ctx, req.Email)
	if existing != nil {
		return nil, ErrUserAlreadyExists
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		return nil, fmt.Errorf("hashing password: %w", err)
	}

	user := &domain.User{
		ID:           uuid.New(),
		Email:        req.Email,
		Username:     req.Username,
		PasswordHash: string(hash),
		IsActive:     true,
		CreatedAt:    time.Now(),
		UpdatedAt:    time.Now(),
	}

	if err := s.userRepo.Create(ctx, user); err != nil {
		return nil, fmt.Errorf("persisting user: %w", err)
	}

	s.auditSvc.Log(ctx, &domain.AuditLog{
		ID:         uuid.New(),
		UserID:     &user.ID,
		Action:     string(domain.ActionUserCreated),
		Resource:   "user",
		ResourceID: user.ID.String(),
		Status:     "success",
		CreatedAt:  time.Now(),
	})

	return user, nil
}

func (s *AuthService) Login(ctx context.Context, req domain.LoginRequest, ip, userAgent string) (*domain.TokenPair, error) {
	user, err := s.userRepo.GetByEmail(ctx, req.Email)
	if err != nil || user == nil {
		s.auditFailedLogin(ctx, req.Email, ip, userAgent)
		return nil, ErrInvalidCredentials
	}

	if !user.IsActive {
		return nil, ErrUserInactive
	}

	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(req.Password)); err != nil {
		s.auditFailedLogin(ctx, req.Email, ip, userAgent)
		return nil, ErrInvalidCredentials
	}

	roles, _ := s.userRepo.GetRoles(ctx, user.ID)
	user.Roles = roles

	tokens, err := s.authProvider.IssueToken(ctx, user)
	if err != nil {
		return nil, fmt.Errorf("issuing tokens: %w", err)
	}

	s.auditSvc.Log(ctx, &domain.AuditLog{
		ID:        uuid.New(),
		UserID:    &user.ID,
		Action:    string(domain.ActionUserLogin),
		Resource:  "auth",
		Status:    "success",
		IPAddress: ip,
		UserAgent: userAgent,
		CreatedAt: time.Now(),
	})

	return tokens, nil
}

func (s *AuthService) Logout(ctx context.Context, tokenID, userID uuid.UUID) error {
	if err := s.authProvider.RevokeToken(ctx, tokenID); err != nil {
		return fmt.Errorf("revoking token: %w", err)
	}

	s.auditSvc.Log(ctx, &domain.AuditLog{
		ID:        uuid.New(),
		UserID:    &userID,
		Action:    string(domain.ActionUserLogout),
		Resource:  "auth",
		Status:    "success",
		CreatedAt: time.Now(),
	})

	return nil
}

func (s *AuthService) Refresh(ctx context.Context, refreshToken string) (*domain.TokenPair, error) {
	return s.authProvider.RefreshToken(ctx, refreshToken)
}

func (s *AuthService) ValidateToken(ctx context.Context, token string) (*domain.Claims, error) {
	return s.authProvider.ValidateToken(ctx, token)
}

func (s *AuthService) auditFailedLogin(ctx context.Context, email, ip, userAgent string) {
	s.auditSvc.Log(ctx, &domain.AuditLog{
		ID:        uuid.New(),
		Action:    string(domain.ActionUserLogin),
		Resource:  "auth",
		Status:    "failure",
		IPAddress: ip,
		UserAgent: userAgent,
		Metadata:  map[string]interface{}{"attempted_email": email},
		CreatedAt: time.Now(),
	})
}
