package middleware

import (
	"github.com/gin-gonic/gin"
	"github.com/yourhandle/iam-system/internal/core/domain"
)

func GetClaims(c *gin.Context) *domain.Claims {
	val, exists := c.Get(claimsKey)
	if !exists {
		return nil
	}
	claims, ok := val.(*domain.Claims)
	if !ok {
		return nil
	}
	return claims
}
