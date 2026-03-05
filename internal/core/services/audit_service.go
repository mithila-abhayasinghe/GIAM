package services

import (
	"context"
	"log"

	"github.com/yourhandle/iam-system/internal/core/domain"
	"github.com/yourhandle/iam-system/internal/ports"
)

type AuditService struct {
	repo ports.AuditRepository
}

func NewAuditService(repo ports.AuditRepository) *AuditService {
	return &AuditService{repo: repo}
}

// Log is deliberately fire-and-forget. Audit failures should never break
// the main request — we log the error and move on.
func (s *AuditService) Log(ctx context.Context, entry *domain.AuditLog) {
	go func() {
		if err := s.repo.Create(context.Background(), entry); err != nil {
			log.Printf("WARN audit log write failed: %v", err)
		}
	}()
}

func (s *AuditService) List(ctx context.Context, filters ports.AuditFilters) ([]*domain.AuditLog, int, error) {
	return s.repo.List(ctx, filters)
}
