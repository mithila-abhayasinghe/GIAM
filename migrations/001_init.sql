-- 001_init.sql
-- Run with: psql -U iam -d iam -f migrations/001_init.sql

CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- Users
CREATE TABLE IF NOT EXISTS users (
    id            UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    email         VARCHAR(255) UNIQUE NOT NULL,
    username      VARCHAR(100) NOT NULL,
    password_hash TEXT NOT NULL,
    is_active     BOOLEAN NOT NULL DEFAULT TRUE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);

-- Roles
CREATE TABLE IF NOT EXISTS roles (
    id          UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    name        VARCHAR(100) UNIQUE NOT NULL,
    description TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Permissions (belong to roles)
CREATE TABLE IF NOT EXISTS permissions (
    id       UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    role_id  UUID NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    name     VARCHAR(255) NOT NULL,
    resource VARCHAR(100) NOT NULL,
    action   VARCHAR(50)  NOT NULL,
    UNIQUE (role_id, resource, action)
);

CREATE INDEX IF NOT EXISTS idx_permissions_role ON permissions(role_id);

-- User <-> Role mapping
CREATE TABLE IF NOT EXISTS user_roles (
    user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role_id     UUID NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    assigned_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (user_id, role_id)
);

-- Audit logs (append-only, no updates/deletes)
CREATE TABLE IF NOT EXISTS audit_logs (
    id          UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id     UUID REFERENCES users(id) ON DELETE SET NULL,
    action      VARCHAR(100) NOT NULL,
    resource    VARCHAR(100) NOT NULL,
    resource_id VARCHAR(255),
    status      VARCHAR(50)  NOT NULL,
    ip_address  VARCHAR(64),
    user_agent  TEXT,
    metadata    JSONB,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_user    ON audit_logs(user_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_action  ON audit_logs(action);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs(created_at DESC);

-- OAuth2 registered clients
CREATE TABLE IF NOT EXISTS oauth2_clients (
    id            UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    client_id     VARCHAR(255) UNIQUE NOT NULL,
    client_secret TEXT NOT NULL,
    name          VARCHAR(255) NOT NULL,
    redirect_uris TEXT[] NOT NULL DEFAULT '{}',
    scopes        TEXT[] NOT NULL DEFAULT '{}',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Seed: default admin role with full access
INSERT INTO roles (id, name, description)
VALUES (uuid_generate_v4(), 'admin', 'Full system access')
ON CONFLICT (name) DO NOTHING;

INSERT INTO roles (id, name, description)
VALUES (uuid_generate_v4(), 'viewer', 'Read-only access')
ON CONFLICT (name) DO NOTHING;

-- Give admin role wildcard permission
INSERT INTO permissions (id, role_id, name, resource, action)
SELECT uuid_generate_v4(), r.id, '*:*', '*', '*'
FROM roles r WHERE r.name = 'admin'
ON CONFLICT (role_id, resource, action) DO NOTHING;
