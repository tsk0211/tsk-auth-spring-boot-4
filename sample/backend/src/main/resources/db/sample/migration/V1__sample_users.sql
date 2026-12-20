-- The application's own user table, for SampleUser (extends JpaBaseUser).
--
-- The library does NOT create this table. It must contain:
--   1. every column JpaBaseUser maps (the first block), and
--   2. one column per field you add (the second block).
-- The auth tables themselves (sessions, signing keys, roles, relationships...) are created by the library's own
-- Flyway; this file only covers the user table.

CREATE TABLE sample_users (
    -- ── columns of JpaBaseUser ─────────────────────────────────────────────────
    id             VARCHAR(100) PRIMARY KEY,
    email          VARCHAR(320) NOT NULL,
    username       VARCHAR(100),
    name           VARCHAR(200),
    avatar         TEXT,
    phone_number   VARCHAR(30),
    status         VARCHAR(20)  NOT NULL DEFAULT 'ACTIVE',
    email_verified BOOLEAN      NOT NULL DEFAULT FALSE,
    phone_verified BOOLEAN      NOT NULL DEFAULT FALSE,
    mfa_enabled    BOOLEAN      NOT NULL DEFAULT FALSE,
    mfa_type       VARCHAR(20),
    last_login_at  TIMESTAMPTZ,
    created_at     TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at     TIMESTAMPTZ  NOT NULL DEFAULT NOW(),

    -- ── columns of SampleUser ──────────────────────────────────────────────────
    display_name   VARCHAR(60),                          -- required at sign-up by validation, nullable here
    birth_date     DATE,
    plan           VARCHAR(20)  NOT NULL DEFAULT 'FREE',
    company_id     VARCHAR(40),
    internal_score INTEGER      NOT NULL DEFAULT 0,

    CONSTRAINT uq_sample_users_email    UNIQUE (email),
    CONSTRAINT uq_sample_users_username UNIQUE (username)
);
