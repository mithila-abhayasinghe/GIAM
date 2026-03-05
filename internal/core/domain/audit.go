package domain

import (
	"time"

	"github.com/google/uuid"
)

type AuditLog struct {
	ID         uuid.UUID              `json:"id"`
	UserID     *uuid.UUID             `json:"user_id,omitempty"`
	Action     string                 `json:"action"`
	Resource   string                 `json:"resource"`
	ResourceID string                 `json:"resource_id,omitempty"`
	Status     string                 `json:"status"` // "success" | "failure"
	IPAddress  string                 `json:"ip_address,omitempty"`
	UserAgent  string                 `json:"user_agent,omitempty"`
	Metadata   map[string]interface{} `json:"metadata,omitempty"`
	CreatedAt  time.Time              `json:"created_at"`
}

// AuditAction is typed so we get autocomplete and avoid magic strings
type AuditAction string

const (
	ActionUserLogin    AuditAction = "user.login"
	ActionUserLogout   AuditAction = "user.logout"
	ActionUserCreated  AuditAction = "user.created"
	ActionUserDeleted  AuditAction = "user.deleted"
	ActionRoleAssigned AuditAction = "role.assigned"
	ActionRoleRevoked  AuditAction = "role.revoked"
	ActionTokenIssued  AuditAction = "token.issued"
	ActionTokenRevoked AuditAction = "token.revoked"
)
