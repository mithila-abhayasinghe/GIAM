package handlers

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/yourhandle/iam-system/internal/adapters/http/middleware"
	"github.com/yourhandle/iam-system/internal/adapters/auth/oauth2"
	"github.com/yourhandle/iam-system/internal/core/domain"
	"github.com/yourhandle/iam-system/internal/core/services"
)

type AuthHandler struct {
	authSvc      *services.AuthService
	oauth2Prov   *oauth2.Provider
}

func NewAuthHandler(authSvc *services.AuthService, oauth2Prov *oauth2.Provider) *AuthHandler {
	return &AuthHandler{authSvc: authSvc, oauth2Prov: oauth2Prov}
}

// POST /auth/register
func (h *AuthHandler) Register(c *gin.Context) {
	var req domain.CreateUserRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	user, err := h.authSvc.Register(c.Request.Context(), req)
	if err != nil {
		if err == services.ErrUserAlreadyExists {
			c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to create user"})
		return
	}

	c.JSON(http.StatusCreated, user)
}

// POST /auth/login
func (h *AuthHandler) Login(c *gin.Context) {
	var req domain.LoginRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	tokens, err := h.authSvc.Login(
		c.Request.Context(),
		req,
		c.ClientIP(),
		c.GetHeader("User-Agent"),
	)
	if err != nil {
		if err == services.ErrInvalidCredentials || err == services.ErrUserInactive {
			c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "login failed"})
		return
	}

	c.JSON(http.StatusOK, tokens)
}

// POST /auth/logout  (requires auth)
func (h *AuthHandler) Logout(c *gin.Context) {
	claims := middleware.GetClaims(c)
	if claims == nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "not authenticated"})
		return
	}

	if err := h.authSvc.Logout(c.Request.Context(), claims.TokenID, claims.UserID); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "logout failed"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "logged out"})
}

// POST /auth/refresh
func (h *AuthHandler) Refresh(c *gin.Context) {
	var body struct {
		RefreshToken string `json:"refresh_token" binding:"required"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	tokens, err := h.authSvc.Refresh(c.Request.Context(), body.RefreshToken)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid or expired refresh token"})
		return
	}

	c.JSON(http.StatusOK, tokens)
}

// GET /auth/me  (requires auth)
func (h *AuthHandler) Me(c *gin.Context) {
	claims := middleware.GetClaims(c)
	c.JSON(http.StatusOK, gin.H{
		"user_id": claims.UserID,
		"email":   claims.Email,
		"roles":   claims.Roles,
	})
}

// POST /oauth2/token
// Handles: client_credentials, authorization_code grant types
func (h *AuthHandler) OAuth2Token(c *gin.Context) {
	var req domain.OAuth2TokenRequest
	if err := c.ShouldBind(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	var (
		tokens *domain.TokenPair
		err    error
	)

	switch req.GrantType {
	case "client_credentials":
		tokens, err = h.oauth2Prov.HandleClientCredentials(
			c.Request.Context(),
			req.ClientID, req.ClientSecret, req.Scope,
		)
	case "authorization_code":
		tokens, err = h.oauth2Prov.HandleAuthorizationCode(
			c.Request.Context(),
			req.Code, req.RedirectURI,
		)
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "unsupported grant_type"})
		return
	}

	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, tokens)
}
