package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/joho/godotenv"

	oauth2adapter "github.com/yourhandle/iam-system/internal/adapters/auth/oauth2"
	jwtadapter "github.com/yourhandle/iam-system/internal/adapters/auth/jwt"
	// These stubs are imported so they're visible to readers / future implementors.
	// Uncomment and wire in when ready.
	// _ "github.com/yourhandle/iam-system/internal/adapters/auth/saml"
	// _ "github.com/yourhandle/iam-system/internal/adapters/auth/oidc"

	httpserver "github.com/yourhandle/iam-system/internal/adapters/http"
	pgadapter "github.com/yourhandle/iam-system/internal/adapters/postgres"
	redisadapter "github.com/yourhandle/iam-system/internal/adapters/redis"
	"github.com/yourhandle/iam-system/internal/core/services"
)

func main() {
	// load .env if present (docker-compose will set envs directly in prod)
	_ = godotenv.Load()

	db := mustConnectDB()
	defer db.Close()

	cache := mustConnectRedis()

	// -- adapters (infrastructure layer) --
	userRepo := pgadapter.NewUserRepo(db)
	roleRepo := pgadapter.NewRoleRepo(db)
	auditRepo := pgadapter.NewAuditRepo(db)
	oauth2Repo := pgadapter.NewOAuth2Repo(db)

	jwtSecret := getEnv("JWT_SECRET", "super-secret-change-me-in-production")
	jwtProv := jwtadapter.NewProvider(jwtSecret, cache)
	oauth2Prov := oauth2adapter.NewProvider(jwtProv, oauth2Repo, cache)

	// -- services (application layer) --
	auditSvc := services.NewAuditService(auditRepo)
	authSvc := services.NewAuthService(userRepo, jwtProv, auditSvc, cache)
	userSvc := services.NewUserService(userRepo, auditSvc)
	rbacSvc := services.NewRBACService(roleRepo)

	// -- HTTP adapter --
	server := httpserver.NewServer(authSvc, userSvc, rbacSvc, auditSvc, oauth2Prov)

	addr := getEnv("SERVER_ADDR", ":8080")
	log.Printf("IAM server starting on %s", addr)
	if err := server.Run(addr); err != nil {
		log.Fatalf("server error: %v", err)
	}
}

func mustConnectDB() *pgxpool.Pool {
	dsn := fmt.Sprintf(
		"host=%s port=%s user=%s password=%s dbname=%s sslmode=%s",
		getEnv("DB_HOST", "localhost"),
		getEnv("DB_PORT", "5432"),
		getEnv("DB_USER", "iam"),
		getEnv("DB_PASS", "iam"),
		getEnv("DB_NAME", "iam"),
		getEnv("DB_SSLMODE", "disable"),
	)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		log.Fatalf("connect postgres: %v", err)
	}

	if err := pool.Ping(ctx); err != nil {
		log.Fatalf("ping postgres: %v", err)
	}

	log.Println("connected to postgres")
	return pool
}

func mustConnectRedis() *redisadapter.Cache {
	cache, err := redisadapter.NewCache(
		getEnv("REDIS_ADDR", "localhost:6379"),
		getEnv("REDIS_PASSWORD", ""),
		0,
	)
	if err != nil {
		log.Fatalf("connect redis: %v", err)
	}
	log.Println("connected to redis")
	return cache
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
