package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/yourhandle/iam-system/internal/core/domain"
	"github.com/yourhandle/iam-system/internal/ports"
)

type AuditRepo struct {
	db *pgxpool.Pool
}

func NewAuditRepo(db *pgxpool.Pool) *AuditRepo {
	return &AuditRepo{db: db}
}

func (r *AuditRepo) Create(ctx context.Context, log *domain.AuditLog) error {
	metadata, _ := json.Marshal(log.Metadata)

	_, err := r.db.Exec(ctx, `
		INSERT INTO audit_logs (id, user_id, action, resource, resource_id, status, ip_address, user_agent, metadata, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
	`, log.ID, log.UserID, log.Action, log.Resource, log.ResourceID,
		log.Status, log.IPAddress, log.UserAgent, metadata, log.CreatedAt)

	if err != nil {
		return fmt.Errorf("insert audit log: %w", err)
	}
	return nil
}

func (r *AuditRepo) List(ctx context.Context, filters ports.AuditFilters) ([]*domain.AuditLog, int, error) {
	if filters.Page < 1 {
		filters.Page = 1
	}
	if filters.PageSize < 1 {
		filters.PageSize = 50
	}

	where := []string{"1=1"}
	args := []interface{}{}
	argIdx := 1

	if filters.UserID != nil {
		where = append(where, fmt.Sprintf("user_id = $%d", argIdx))
		args = append(args, *filters.UserID)
		argIdx++
	}
	if filters.Action != "" {
		where = append(where, fmt.Sprintf("action = $%d", argIdx))
		args = append(args, filters.Action)
		argIdx++
	}
	if filters.Status != "" {
		where = append(where, fmt.Sprintf("status = $%d", argIdx))
		args = append(args, filters.Status)
		argIdx++
	}

	whereClause := strings.Join(where, " AND ")

	var total int
	countQuery := fmt.Sprintf("SELECT COUNT(*) FROM audit_logs WHERE %s", whereClause)
	if err := r.db.QueryRow(ctx, countQuery, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	offset := (filters.Page - 1) * filters.PageSize
	listArgs := append(args, filters.PageSize, offset)
	listQuery := fmt.Sprintf(`
		SELECT id, user_id, action, resource, resource_id, status, ip_address, user_agent, metadata, created_at
		FROM audit_logs
		WHERE %s
		ORDER BY created_at DESC
		LIMIT $%d OFFSET $%d
	`, whereClause, argIdx, argIdx+1)

	rows, err := r.db.Query(ctx, listQuery, listArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var logs []*domain.AuditLog
	for rows.Next() {
		log := &domain.AuditLog{}
		var metaRaw []byte
		var userID *uuid.UUID

		if err := rows.Scan(&log.ID, &userID, &log.Action, &log.Resource, &log.ResourceID,
			&log.Status, &log.IPAddress, &log.UserAgent, &metaRaw, &log.CreatedAt); err != nil {
			return nil, 0, err
		}

		log.UserID = userID
		if metaRaw != nil {
			json.Unmarshal(metaRaw, &log.Metadata)
		}

		logs = append(logs, log)
	}

	return logs, total, nil
}
