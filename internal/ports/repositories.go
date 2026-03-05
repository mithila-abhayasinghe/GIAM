package ports

import (
	"context"

	"github.com/google/uuid"
	"github.com/yourhandle/iam-system/internal/core/domain"
)

// UserRepository is the storage port for users.
// Adapters: postgres (production), in-memory (testing)
type UserRepository interface {
	Create(ctx context.Context, user *domain.User) error
	GetByID(ctx context.Context, id uuid.UUID) (*domain.User, error)
	GetByEmail(ctx context.Context, email string) (*domain.User, error)
	List(ctx context.Context, offset, limit int) ([]*domain.User, int, error)
	Update(ctx context.Context, user *domain.User) error
	Delete(ctx context.Context, id uuid.UUID) error
	AssignRole(ctx context.Context, userID, roleID uuid.UUID) error
	RevokeRole(ctx context.Context, userID, roleID uuid.UUID) error
	GetRoles(ctx context.Context, userID uuid.UUID) ([]domain.Role, error)
}

// RoleRepository handles RBAC role storage
type RoleRepository interface {
	Create(ctx context.Context, role *domain.Role) error
	GetByID(ctx context.Context, id uuid.UUID) (*domain.Role, error)
	GetByName(ctx context.Context, name string) (*domain.Role, error)
	List(ctx context.Context) ([]*domain.Role, error)
	Delete(ctx context.Context, id uuid.UUID) error
	AddPermission(ctx context.Context, roleID uuid.UUID, perm *domain.Permission) error
}

// AuditRepository is append-only by design — we never update or delete audit logs
type AuditRepository interface {
	Create(ctx context.Context, log *domain.AuditLog) error
	List(ctx context.Context, filters AuditFilters) ([]*domain.AuditLog, int, error)
}

// OAuth2Repository stores registered client applications
type OAuth2Repository interface {
	CreateClient(ctx context.Context, client *domain.OAuth2Client) error
	GetClientByClientID(ctx context.Context, clientID string) (*domain.OAuth2Client, error)
}

type AuditFilters struct {
	UserID   *uuid.UUID
	Action   string
	Status   string
	Page     int
	PageSize int
}
