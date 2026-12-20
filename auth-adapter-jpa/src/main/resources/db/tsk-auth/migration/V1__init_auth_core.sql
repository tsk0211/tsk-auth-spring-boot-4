-- TSK Auth — full schema, single-migration baseline (fresh databases only, no upgrade path).
-- History tracked in: flyway_schema_history_auth
-- IDs use VARCHAR(100) — custom UID format: U-{UUID_NO_DASHES}{RANDOM_HEX}-{TIMESTAMP}

-- ── Credentials ───────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS user_credentials (
    user_id                VARCHAR(100) PRIMARY KEY,
    password_hash          ${tsk_text},
    pin_hash               ${tsk_text},
    totp_secret            ${tsk_text},
    backup_codes           ${tsk_text},
    reset_token_hash       VARCHAR(255)       NULL,
    reset_token_expires_at ${tsk_timestamp} NULL,
    reset_token_used       BOOLEAN     NOT NULL DEFAULT FALSE,
    updated_at             ${tsk_timestamp} NOT NULL DEFAULT ${tsk_now}
);

CREATE UNIQUE INDEX idx_user_credentials_reset_token_hash
    ON user_credentials (reset_token_hash);

-- ── Sessions ──────────────────────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS auth_sessions (
    id             VARCHAR(100) PRIMARY KEY,
    user_id        VARCHAR(100) NOT NULL,
    expires_at     ${tsk_timestamp}  NOT NULL,
    revoked        BOOLEAN      NOT NULL DEFAULT FALSE,
    device_info    ${tsk_text},
    ip_address     VARCHAR(45),
    created_at     ${tsk_timestamp}  NOT NULL DEFAULT ${tsk_now},
    rotated_at     ${tsk_timestamp},
    last_active_at ${tsk_timestamp},
    geolocation_data ${tsk_text}
);

CREATE INDEX idx_as_user_id         ON auth_sessions (user_id);
CREATE INDEX idx_as_expires_revoked ON auth_sessions (expires_at, revoked);

-- ── Default user table (used when no custom user entity is configured) ─────────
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
    avatar         ${tsk_text},
    last_login_at  ${tsk_timestamp},
    created_at     ${tsk_timestamp}  NOT NULL DEFAULT ${tsk_now},
    updated_at     ${tsk_timestamp}  NOT NULL DEFAULT ${tsk_now},
    CONSTRAINT uq_tau_email    UNIQUE (email),
    CONSTRAINT uq_tau_username UNIQUE (username),
    -- provider_id is NULL for every local/credential account; Postgres UNIQUE constraints treat
    -- NULLs as distinct from each other, so local accounts are unaffected.
    CONSTRAINT uq_tau_provider_provider_id UNIQUE (provider, provider_id)
);

-- ── M2M — API keys & OAuth2 clients ──────────────────────────────────────────
CREATE TABLE IF NOT EXISTS api_keys (
    id             VARCHAR(100) PRIMARY KEY,
    user_id        VARCHAR(100) NOT NULL,
    name           VARCHAR(100) NOT NULL,
    display_prefix VARCHAR(20),
    hashed_key     VARCHAR(255) NOT NULL UNIQUE,
    scopes         JSON,
    expires_at     ${tsk_timestamp},
    last_used_at   ${tsk_timestamp},
    created_at     ${tsk_timestamp}  NOT NULL DEFAULT ${tsk_now},
    revoked        BOOLEAN      NOT NULL DEFAULT FALSE
);

CREATE INDEX idx_ak_user_id    ON api_keys (user_id);
CREATE INDEX idx_ak_hashed_key ON api_keys (hashed_key);

CREATE TABLE IF NOT EXISTS oauth2_clients (
    id            VARCHAR(100) PRIMARY KEY,
    client_id     VARCHAR(100) NOT NULL UNIQUE,
    hashed_secret ${tsk_text}         NOT NULL,
    name          VARCHAR(100) NOT NULL,
    scopes        JSON,
    active        BOOLEAN      NOT NULL DEFAULT TRUE,
    created_at    ${tsk_timestamp}  NOT NULL DEFAULT ${tsk_now}
);

CREATE INDEX idx_oc_client_id ON oauth2_clients (client_id);

-- ── Signing keys (RSA/AES key rotation) ──────────────────────────────────────
CREATE TABLE IF NOT EXISTS auth_signing_keys (
    kid                    VARCHAR(32)  PRIMARY KEY,
    key_type               VARCHAR(10)  NOT NULL,
    status                 VARCHAR(10)  NOT NULL,
    algorithm              VARCHAR(10)  NOT NULL,
    encrypted_key_material ${tsk_text}         NOT NULL,
    public_key_pem         ${tsk_text},
    created_at             ${tsk_timestamp}  NOT NULL DEFAULT ${tsk_now},
    expires_at             ${tsk_timestamp}
);

CREATE INDEX idx_ask_type_status ON auth_signing_keys (key_type, status);

-- ── Ephemeral auth state (multi-step flows, lazy TTL expiry) ──────────────────
CREATE TABLE IF NOT EXISTS auth_state (
    state_key   VARCHAR(255) PRIMARY KEY,
    state_value ${tsk_text}         NOT NULL,
    expires_at ${tsk_timestamp}  NOT NULL
);

CREATE INDEX idx_auth_state_expires ON auth_state (expires_at);

-- ── RBAC + ReBAC + ABAC policy engine schema ──────────────────────────────────
--   tsk_auth_role                  — flat, independent role names (no rank column)
--   tsk_auth_permission            — the (resource, action) permission vocabulary
--   tsk_auth_role_permission       — which permissions a role grants
--   tsk_auth_relationship          — ReBAC: subject -> role -> resource, as a versioned,
--                                     soft-revocable ALLOW/DENY policy assignment
--   tsk_auth_policy                — ABAC: condition expressions attached to a (permission, role),
--                                     with DRAFT -> ACTIVE -> DEPRECATED/DISABLED lifecycle
--   tsk_auth_policy_version_audit  — audit trail of policy lifecycle transitions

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
    granted_at    ${tsk_timestamp}    NOT NULL,
    granted_by    VARCHAR(100),
    -- effect: ALLOW (default) or DENY. An applicable DENY assignment always overrides an
    -- applicable ALLOW for the same permission, regardless of evaluation order — see
    -- RbacRoleGrantRule / EvaluationState / DefaultPolicyEngine.
    effect        VARCHAR(8)   NOT NULL DEFAULT 'ALLOW',
    -- status: ACTIVE (default) or REVOKED. Revocation (JpaRelationshipStore.revoke) is a soft
    -- state transition, not a delete, so who granted/revoked what remains auditable. Every read
    -- query in JpaRelationshipStore filters status = 'ACTIVE'.
    status        VARCHAR(8)   NOT NULL DEFAULT 'ACTIVE'
);

CREATE INDEX idx_tar_subject        ON tsk_auth_relationship (subject_type, subject_id);
CREATE INDEX idx_tar_resource       ON tsk_auth_relationship (resource_type, resource_id);
CREATE INDEX idx_tar_subject_status ON tsk_auth_relationship (subject_type, subject_id, status);

CREATE TABLE IF NOT EXISTS tsk_auth_policy (
    id             VARCHAR(64)  NOT NULL PRIMARY KEY,
    resource       VARCHAR(64)  NOT NULL,
    action         VARCHAR(64)  NOT NULL,
    role           VARCHAR(64)  REFERENCES tsk_auth_role(name),
    condition_expr VARCHAR(500) NOT NULL,
    -- policy_key identifies "the same policy" across edits/versions; version increments 1, 2, 3...
    -- within a policy_key. "Only one ACTIVE version per policy_key" is enforced in
    -- JpaPolicyStore.publish (transactionally deprecates the prior ACTIVE row before activating
    -- the new one), not a DB constraint — a partial unique index would need to special-case
    -- DEPRECATED/DISABLED rows, and portability between H2 (tests) and Postgres (prod) for
    -- partial/filtered unique indexes isn't worth the complexity here.
    policy_key     VARCHAR(64)  NOT NULL,
    version        INT          NOT NULL DEFAULT 1,
    status         VARCHAR(12)  NOT NULL DEFAULT 'ACTIVE',
    created_at     ${tsk_timestamp}    NOT NULL DEFAULT ${tsk_now},
    activated_at   ${tsk_timestamp},
    activated_by   VARCHAR(100),
    FOREIGN KEY (resource, action) REFERENCES tsk_auth_permission(resource, action)
);

CREATE INDEX idx_tap_policy_key_status ON tsk_auth_policy (policy_key, status);

CREATE TABLE IF NOT EXISTS tsk_auth_policy_version_audit (
    id          VARCHAR(64)  NOT NULL PRIMARY KEY,
    policy_id   VARCHAR(64)  NOT NULL,
    policy_key  VARCHAR(64)  NOT NULL,
    from_status VARCHAR(12),
    to_status   VARCHAR(12)  NOT NULL,
    changed_at  ${tsk_timestamp}    NOT NULL,
    changed_by  VARCHAR(100)
);

CREATE INDEX idx_tapva_policy_key ON tsk_auth_policy_version_audit (policy_key);

-- ── Seed the built-in role/permission vocabulary ──
-- These four roles are a starting point, not a fixed set: consuming apps are expected to define
-- their own flat, resource-scoped roles via RolePermissionPort as needed.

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
