package postgres

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/yourhandle/iam-system/internal/core/domain"
)

type RoleRepo struct {
	db *pgxpool.Pool
}

func NewRoleRepo(db *pgxpool.Pool) *RoleRepo {
	return &RoleRepo{db: db}
}

func (r *RoleRepo) Create(ctx context.Context, role *domain.Role) error {
	_, err := r.db.Exec(ctx, `
		INSERT INTO roles (id, name, description, created_at)
		VALUES ($1, $2, $3, $4)
	`, role.ID, role.Name, role.Description, role.CreatedAt)
	if err != nil {
		return fmt.Errorf("insert role: %w", err)
	}
	return nil
}

func (r *RoleRepo) GetByID(ctx context.Context, id uuid.UUID) (*domain.Role, error) {
	role := &domain.Role{}
	err := r.db.QueryRow(ctx, `
		SELECT id, name, description, created_at FROM roles WHERE id=$1
	`, id).Scan(&role.ID, &role.Name, &role.Description, &role.CreatedAt)
	if err != nil {
		return nil, fmt.Errorf("get role: %w", err)
	}

	perms, _ := r.getPermissions(ctx, id)
	role.Permissions = perms

	return role, nil
}

func (r *RoleRepo) GetByName(ctx context.Context, name string) (*domain.Role, error) {
	role := &domain.Role{}
	err := r.db.QueryRow(ctx, `
		SELECT id, name, description, created_at FROM roles WHERE name=$1
	`, name).Scan(&role.ID, &role.Name, &role.Description, &role.CreatedAt)
	if err != nil {
		return nil, fmt.Errorf("get role by name: %w", err)
	}
	return role, nil
}

func (r *RoleRepo) List(ctx context.Context) ([]*domain.Role, error) {
	rows, err := r.db.Query(ctx, `
		SELECT id, name, description, created_at FROM roles ORDER BY created_at DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var roles []*domain.Role
	for rows.Next() {
		role := &domain.Role{}
		if err := rows.Scan(&role.ID, &role.Name, &role.Description, &role.CreatedAt); err != nil {
			return nil, err
		}
		perms, _ := r.getPermissions(ctx, role.ID)
		role.Permissions = perms
		roles = append(roles, role)
	}

	return roles, nil
}

func (r *RoleRepo) Delete(ctx context.Context, id uuid.UUID) error {
	_, err := r.db.Exec(ctx, "DELETE FROM roles WHERE id=$1", id)
	return err
}

func (r *RoleRepo) AddPermission(ctx context.Context, roleID uuid.UUID, perm *domain.Permission) error {
	_, err := r.db.Exec(ctx, `
		INSERT INTO permissions (id, role_id, name, resource, action)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (role_id, resource, action) DO NOTHING
	`, perm.ID, roleID, perm.Name, perm.Resource, perm.Action)
	return err
}

func (r *RoleRepo) getPermissions(ctx context.Context, roleID uuid.UUID) ([]domain.Permission, error) {
	rows, err := r.db.Query(ctx, `
		SELECT id, name, resource, action FROM permissions WHERE role_id=$1
	`, roleID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var perms []domain.Permission
	for rows.Next() {
		var p domain.Permission
		if err := rows.Scan(&p.ID, &p.Name, &p.Resource, &p.Action); err != nil {
			return nil, err
		}
		perms = append(perms, p)
	}
	return perms, nil
}
