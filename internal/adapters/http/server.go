package http

import (
	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
	oauth2adapter "github.com/yourhandle/iam-system/internal/adapters/auth/oauth2"
	"github.com/yourhandle/iam-system/internal/adapters/http/handlers"
	"github.com/yourhandle/iam-system/internal/adapters/http/middleware"
	"github.com/yourhandle/iam-system/internal/core/services"
)

type Server struct {
	router *gin.Engine
}

func NewServer(
	authSvc *services.AuthService,
	userSvc *services.UserService,
	rbacSvc *services.RBACService,
	auditSvc *services.AuditService,
	oauth2Prov *oauth2adapter.Provider,
) *Server {
	r := gin.New()
	r.Use(gin.Logger(), gin.Recovery())

	r.Use(cors.New(cors.Config{
		AllowOrigins:     []string{"http://localhost:5173", "http://localhost:3000"},
		AllowMethods:     []string{"GET", "POST", "PATCH", "DELETE", "OPTIONS"},
		AllowHeaders:     []string{"Origin", "Content-Type", "Authorization"},
		AllowCredentials: true,
	}))

	authH := handlers.NewAuthHandler(authSvc, oauth2Prov)
	userH := handlers.NewUserHandler(userSvc)
	roleH := handlers.NewRoleHandler(rbacSvc)
	auditH := handlers.NewAuditHandler(auditSvc)

	authMiddleware := middleware.Auth(authSvc)
	adminOnly := middleware.RequireRole("admin")

	// public routes
	auth := r.Group("/auth")
	{
		auth.POST("/register", authH.Register)
		auth.POST("/login", authH.Login)
		auth.POST("/refresh", authH.Refresh)
	}

	// oauth2 token endpoint (standard path)
	r.POST("/oauth2/token", authH.OAuth2Token)

	// protected routes
	api := r.Group("/api/v1")
	api.Use(authMiddleware)
	{
		api.POST("/auth/logout", authH.Logout)
		api.GET("/auth/me", authH.Me)

		// users (admin only for write ops)
		users := api.Group("/users")
		{
			users.GET("", adminOnly, userH.List)
			users.GET("/:id", userH.Get)
			users.PATCH("/:id", adminOnly, userH.Update)
			users.DELETE("/:id", adminOnly, userH.Delete)
			users.POST("/:id/roles", adminOnly, userH.AssignRole)
			users.DELETE("/:id/roles/:roleId", adminOnly, userH.RevokeRole)
		}

		// roles (admin only)
		roles := api.Group("/roles")
		roles.Use(adminOnly)
		{
			roles.GET("", roleH.List)
			roles.GET("/:id", roleH.Get)
			roles.POST("", roleH.Create)
			roles.DELETE("/:id", roleH.Delete)
			roles.POST("/:id/permissions", roleH.AddPermission)
		}

		// audit logs (admin only)
		api.GET("/audit-logs", adminOnly, auditH.List)
	}

	r.GET("/health", func(c *gin.Context) {
		c.JSON(200, gin.H{"status": "ok", "service": "iam-system"})
	})

	return &Server{router: r}
}

func (s *Server) Run(addr string) error {
	return s.router.Run(addr)
}
