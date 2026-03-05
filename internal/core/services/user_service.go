package services

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/yourhandle/iam-system/internal/core/domain"
	"github.com/yourhandle/iam-system/internal/ports"
)

type UserService struct {
	userRepo ports.UserRepository
	auditSvc *AuditService
}

func NewUserService(userRepo ports.UserRepository, auditSvc *AuditService) *UserService {
	return &UserService{userRepo: userRepo, auditSvc: auditSvc}
}

func (s *UserService) GetUser(ctx context.Context, id uuid.UUID) (*domain.User, error) {
	user, err := s.userRepo.GetByID(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("user not found: %w", err)
	}

	roles, _ := s.userRepo.GetRoles(ctx, id)
	user.Roles = roles

	return user, nil
}

func (s *UserService) ListUsers(ctx context.Context, page, pageSize int) ([]*domain.User, int, error) {
	if page < 1 {
		page = 1
	}
	if pageSize < 1 || pageSize > 100 {
		pageSize = 20
	}
	offset := (page - 1) * pageSize
	return s.userRepo.List(ctx, offset, pageSize)
}

func (s *UserService) UpdateUser(ctx context.Context, id uuid.UUID, req domain.UpdateUserRequest) (*domain.User, error) {
	user, err := s.userRepo.GetByID(ctx, id)
	if err != nil {
		return nil, ErrUserNotFound
	}

	if req.Username != "" {
		user.Username = req.Username
	}
	if req.IsActive != nil {
		user.IsActive = *req.IsActive
	}
	user.UpdatedAt = time.Now()

	if err := s.userRepo.Update(ctx, user); err != nil {
		return nil, fmt.Errorf("updating user: %w", err)
	}

	return user, nil
}

func (s *UserService) DeleteUser(ctx context.Context, id uuid.UUID, deletedBy uuid.UUID) error {
	if err := s.userRepo.Delete(ctx, id); err != nil {
		return fmt.Errorf("deleting user: %w", err)
	}

	s.auditSvc.Log(ctx, &domain.AuditLog{
		ID:         uuid.New(),
		UserID:     &deletedBy,
		Action:     string(domain.ActionUserDeleted),
		Resource:   "user",
		ResourceID: id.String(),
		Status:     "success",
	})

	return nil
}

func (s *UserService) AssignRole(ctx context.Context, userID, roleID uuid.UUID, assignedBy uuid.UUID) error {
	if err := s.userRepo.AssignRole(ctx, userID, roleID); err != nil {
		return fmt.Errorf("assigning role: %w", err)
	}

	s.auditSvc.Log(ctx, &domain.AuditLog{
		ID:         uuid.New(),
		UserID:     &assignedBy,
		Action:     string(domain.ActionRoleAssigned),
		Resource:   "user",
		ResourceID: userID.String(),
		Status:     "success",
		Metadata:   map[string]interface{}{"role_id": roleID.String()},
	})

	return nil
}

func (s *UserService) RevokeRole(ctx context.Context, userID, roleID uuid.UUID, revokedBy uuid.UUID) error {
	if err := s.userRepo.RevokeRole(ctx, userID, roleID); err != nil {
		return fmt.Errorf("revoking role: %w", err)
	}

	s.auditSvc.Log(ctx, &domain.AuditLog{
		ID:         uuid.New(),
		UserID:     &revokedBy,
		Action:     string(domain.ActionRoleRevoked),
		Resource:   "user",
		ResourceID: userID.String(),
		Status:     "success",
		Metadata:   map[string]interface{}{"role_id": roleID.String()},
	})

	return nil
}
