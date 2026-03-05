package services

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/yourhandle/iam-system/internal/core/domain"
	"github.com/yourhandle/iam-system/internal/ports"
)

type RBACService struct {
	roleRepo ports.RoleRepository
}

func NewRBACService(roleRepo ports.RoleRepository) *RBACService {
	return &RBACService{roleRepo: roleRepo}
}

func (s *RBACService) CreateRole(ctx context.Context, req domain.CreateRoleRequest) (*domain.Role, error) {
	existing, _ := s.roleRepo.GetByName(ctx, req.Name)
	if existing != nil {
		return nil, fmt.Errorf("role %q already exists", req.Name)
	}

	role := &domain.Role{
		ID:          uuid.New(),
		Name:        req.Name,
		Description: req.Description,
		CreatedAt:   time.Now(),
	}

	if err := s.roleRepo.Create(ctx, role); err != nil {
		return nil, fmt.Errorf("creating role: %w", err)
	}

	return role, nil
}

func (s *RBACService) GetRole(ctx context.Context, id uuid.UUID) (*domain.Role, error) {
	return s.roleRepo.GetByID(ctx, id)
}

func (s *RBACService) ListRoles(ctx context.Context) ([]*domain.Role, error) {
	return s.roleRepo.List(ctx)
}

func (s *RBACService) DeleteRole(ctx context.Context, id uuid.UUID) error {
	return s.roleRepo.Delete(ctx, id)
}

func (s *RBACService) AddPermission(ctx context.Context, roleID uuid.UUID, req domain.AddPermissionRequest) error {
	perm := &domain.Permission{
		ID:       uuid.New(),
		Name:     fmt.Sprintf("%s:%s", req.Resource, req.Action),
		Resource: req.Resource,
		Action:   req.Action,
	}
	return s.roleRepo.AddPermission(ctx, roleID, perm)
}

// HasPermission checks a slice of roles for a resource+action combo.
// This is a flat check — no role hierarchy or inheritance for now.
// TODO: add role inheritance if needed (child roles inherit parent perms)
func (s *RBACService) HasPermission(roles []domain.Role, resource, action string) bool {
	for _, role := range roles {
		for _, perm := range role.Permissions {
			if perm.Resource == resource && (perm.Action == action || perm.Action == "*") {
				return true
			}
		}
	}
	return false
}
