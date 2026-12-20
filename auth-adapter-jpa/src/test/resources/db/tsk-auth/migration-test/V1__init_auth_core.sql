-- TEST-ONLY variant of the real V1 migration (src/main/resources), used only via the
-- "migration-test" Flyway location so there's no ambiguity with the production migration path.
-- Identical schema, with H2-only adjustments:
--   1. TIMESTAMPTZ -> TIMESTAMP (H2, even in MODE=PostgreSQL, doesn't recognize "TIMESTAMPTZ")
--   2. The partial unique index on user_credentials drops its WHERE clause (H2 doesn't support
--      partial indexes)
--   3. auth_state columns renamed key/value -> state_key/state_value (both reserved words in H2);
--      that table isn't touched by the RBAC store tests anyway, so an exact column-name match
--      doesn't matter

CREATE TABLE IF NOT EXISTS user_credentials (
    user_id                VARCHAR(100) PRIMARY KEY,
    password_hash          TEXT,
    pin_hash               TEXT,
    totp_secret            TEXT,
    backup_codes           TEXT,
    reset_token_hash       TEXT      NULL,
    reset_token_expires_at TIMESTAMP NULL,
    reset_token_used       BOOLEAN   NOT NULL DEFAULT FALSE,
    updated_at             TIMESTAMP NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_user_credentials_reset_token_hash
    ON user_credentials (reset_token_hash);

CREATE TABLE IF NOT EXISTS auth_sessions (
    id             VARCHAR(100) PRIMARY KEY,
    user_id        VARCHAR(100) NOT NULL,
    expires_at     TIMESTAMP    NOT NULL,
    revoked        BOOLEAN      NOT NULL DEFAULT FALSE,
    device_info    TEXT,
    ip_address     VARCHAR(45),
    created_at     TIMESTAMP    NOT NULL DEFAULT NOW(),
    rotated_at     TIMESTAMP,
    last_active_at TIMESTAMP,
    geolocation_data TEXT
);

CREATE INDEX IF NOT EXISTS idx_as_user_id         ON auth_sessions (user_id);
CREATE INDEX IF NOT EXISTS idx_as_expires_revoked ON auth_sessions (expires_at, revoked);

CREATE TABLE IF NOT EXISTS tsk_auth_users (
    id             VARCHAR(100) PRIMARY KEY,
    email          VARCHAR(320) NOT NULL,
    username       VARCHAR(100),
    phone_number   VARCHAR(30),
    status         VARCHAR(20)  NOT NULL DEFAULT 'ACTIVE',
    provider       VARCHAR(50),
    provider_id    VARCHAR(200),
    email_verified BOOLEAN      NOT NULL DEFAULT FALSE,
    phone_verified BOOLEAN      NOT NULL DEFAULT FALSE,
    mfa_enabled    BOOLEAN      NOT NULL DEFAULT FALSE,
    mfa_type       VARCHAR(20)  NULL,
    deleted        BOOLEAN      NOT NULL DEFAULT FALSE,
    name           VARCHAR(200),
    avatar         TEXT,
    last_login_at  TIMESTAMP,
    created_at     TIMESTAMP    NOT NULL DEFAULT NOW(),
    updated_at     TIMESTAMP    NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_tau_email    UNIQUE (email),
    CONSTRAINT uq_tau_username UNIQUE (username),
    CONSTRAINT uq_tau_provider_provider_id UNIQUE (provider, provider_id)
);

CREATE TABLE IF NOT EXISTS api_keys (
    id             VARCHAR(100) PRIMARY KEY,
    user_id        VARCHAR(100) NOT NULL,
    name           VARCHAR(100) NOT NULL,
    display_prefix VARCHAR(20),
    hashed_key     TEXT         NOT NULL UNIQUE,
    scopes         JSON,
    expires_at     TIMESTAMP,
    last_used_at   TIMESTAMP,
    created_at     TIMESTAMP    NOT NULL DEFAULT NOW(),
    revoked        BOOLEAN      NOT NULL DEFAULT FALSE
);

CREATE INDEX IF NOT EXISTS idx_ak_user_id    ON api_keys (user_id);
CREATE INDEX IF NOT EXISTS idx_ak_hashed_key ON api_keys (hashed_key);

CREATE TABLE IF NOT EXISTS oauth2_clients (
    id            VARCHAR(100) PRIMARY KEY,
    client_id     VARCHAR(100) NOT NULL UNIQUE,
    hashed_secret TEXT         NOT NULL,
    name          VARCHAR(100) NOT NULL,
    scopes        JSON,
    active        BOOLEAN      NOT NULL DEFAULT TRUE,
    created_at    TIMESTAMP    NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_oc_client_id ON oauth2_clients (client_id);

CREATE TABLE IF NOT EXISTS auth_signing_keys (
    kid                    VARCHAR(32)  PRIMARY KEY,
    key_type               VARCHAR(10)  NOT NULL,
    status                 VARCHAR(10)  NOT NULL,
    algorithm              VARCHAR(10)  NOT NULL,
    encrypted_key_material TEXT         NOT NULL,
    public_key_pem         TEXT,
    created_at             TIMESTAMP    NOT NULL DEFAULT NOW(),
    expires_at             TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_ask_type_status ON auth_signing_keys (key_type, status);

CREATE TABLE IF NOT EXISTS auth_state (
    state_key   VARCHAR(255) PRIMARY KEY,
    state_value TEXT         NOT NULL,
    expires_at  TIMESTAMP    NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_auth_state_expires ON auth_state (expires_at);

-- ── RBAC + ReBAC + ABAC policy engine schema (identical to production V1) ──

CREATE TABLE IF NOT EXISTS tsk_auth_role (
    name VARCHAR(64) NOT NULL PRIMARY KEY
);

CREATE TABLE IF NOT EXISTS tsk_auth_permission (
    resource VARCHAR(64) NOT NULL,
    action   VARCHAR(64) NOT NULL,
    PRIMARY KEY (resource, action)
);

CREATE TABLE IF NOT EXISTS tsk_auth_role_permission (
    role     VARCHAR(64) NOT NULL REFERENCES tsk_auth_role(name),
    resource VARCHAR(64) NOT NULL,
    action   VARCHAR(64) NOT NULL,
    PRIMARY KEY (role, resource, action),
    FOREIGN KEY (resource, action) REFERENCES tsk_auth_permission(resource, action)
);

CREATE TABLE IF NOT EXISTS tsk_auth_relationship (
    id            VARCHAR(64)  NOT NULL PRIMARY KEY,
    subject_type  VARCHAR(64)  NOT NULL,
    subject_id    VARCHAR(100) NOT NULL,
    resource_type VARCHAR(64)  NOT NULL,
    resource_id   VARCHAR(100) NOT NULL,
    role          VARCHAR(64)  NOT NULL REFERENCES tsk_auth_role(name),
    granted_at    TIMESTAMP    NOT NULL,
    granted_by    VARCHAR(100),
    effect        VARCHAR(8)   NOT NULL DEFAULT 'ALLOW',
    status        VARCHAR(8)   NOT NULL DEFAULT 'ACTIVE'
);

CREATE INDEX IF NOT EXISTS idx_tar_subject        ON tsk_auth_relationship (subject_type, subject_id);
CREATE INDEX IF NOT EXISTS idx_tar_resource       ON tsk_auth_relationship (resource_type, resource_id);
CREATE INDEX IF NOT EXISTS idx_tar_subject_status ON tsk_auth_relationship (subject_type, subject_id, status);

CREATE TABLE IF NOT EXISTS tsk_auth_policy (
    id             VARCHAR(64)  NOT NULL PRIMARY KEY,
    resource       VARCHAR(64)  NOT NULL,
    action         VARCHAR(64)  NOT NULL,
    role           VARCHAR(64)  REFERENCES tsk_auth_role(name),
    condition_expr VARCHAR(500) NOT NULL,
    policy_key     VARCHAR(64)  NOT NULL,
    version        INT          NOT NULL DEFAULT 1,
    status         VARCHAR(12)  NOT NULL DEFAULT 'ACTIVE',
    created_at     TIMESTAMP    NOT NULL DEFAULT NOW(),
    activated_at   TIMESTAMP,
    activated_by   VARCHAR(100),
    FOREIGN KEY (resource, action) REFERENCES tsk_auth_permission(resource, action)
);

CREATE INDEX IF NOT EXISTS idx_tap_policy_key_status ON tsk_auth_policy (policy_key, status);

CREATE TABLE IF NOT EXISTS tsk_auth_policy_version_audit (
    id          VARCHAR(64)  NOT NULL PRIMARY KEY,
    policy_id   VARCHAR(64)  NOT NULL,
    policy_key  VARCHAR(64)  NOT NULL,
    from_status VARCHAR(12),
    to_status   VARCHAR(12)  NOT NULL,
    changed_at  TIMESTAMP    NOT NULL,
    changed_by  VARCHAR(100)
);

CREATE INDEX IF NOT EXISTS idx_tapva_policy_key ON tsk_auth_policy_version_audit (policy_key);

INSERT INTO tsk_auth_role (name) VALUES ('OWNER'), ('ADMIN'), ('USER'), ('VISITOR');

INSERT INTO tsk_auth_permission (resource, action) VALUES
    ('account', 'read'), ('account', 'update'), ('account', 'delete-self'),
    ('identity', 'user-read'), ('identity', 'user-create'), ('identity', 'user-update'),
    ('identity', 'user-disable'), ('identity', 'user-delete'),
    ('identity', 'admin-create'), ('identity', 'admin-disable'), ('identity', 'admin-delete'),
    ('identity', 'role-assign'),
    ('data', 'read'), ('data', 'write'), ('data', 'delete'),
    ('system', 'config'), ('system', 'audit'), ('system', 'ownership');

INSERT INTO tsk_auth_role_permission (role, resource, action)
    SELECT 'OWNER', resource, action FROM tsk_auth_permission;

INSERT INTO tsk_auth_role_permission (role, resource, action)
    SELECT 'ADMIN', resource, action FROM tsk_auth_permission
    WHERE NOT (resource = 'identity' AND action = 'admin-delete')
      AND NOT (resource = 'system' AND action = 'ownership');

INSERT INTO tsk_auth_role_permission (role, resource, action) VALUES
    ('USER', 'account', 'read'), ('USER', 'account', 'update'), ('USER', 'account', 'delete-self'),
    ('USER', 'data', 'read'), ('USER', 'data', 'write');

INSERT INTO tsk_auth_role_permission (role, resource, action) VALUES
    ('VISITOR', 'account', 'read'), ('VISITOR', 'data', 'read');
