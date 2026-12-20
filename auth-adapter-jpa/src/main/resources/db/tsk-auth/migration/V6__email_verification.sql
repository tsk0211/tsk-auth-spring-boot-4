-- Email verification tokens (auth-email module).
--
-- Only hashes are stored: token_hash = SHA-256 of the emailed link token, code_hash = HMAC of the
-- emailed short code. A row is "consumed" (used, superseded or burned) when consumed_at is set.
-- token_hash / code_hash are NULL when the configured mode doesn't use them; the UNIQUE constraint on
-- token_hash allows many NULLs on both PostgreSQL and H2.
-- Numbering: V5 is auth-notifications' table; this module's migrations share the same Flyway location.

CREATE TABLE IF NOT EXISTS tsk_auth_email_verification (
    id              VARCHAR(64)  PRIMARY KEY,
    user_id         VARCHAR(100) NOT NULL,
    email           VARCHAR(320) NOT NULL,
    purpose         VARCHAR(40)  NOT NULL,
    token_hash      VARCHAR(64)  UNIQUE,
    code_hash       VARCHAR(64),
    created_at      TIMESTAMPTZ  NOT NULL,
    expires_at      TIMESTAMPTZ  NOT NULL,
    code_expires_at TIMESTAMPTZ,
    attempts        INT          NOT NULL DEFAULT 0,
    consumed_at     TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_tsk_auth_ev_user    ON tsk_auth_email_verification (user_id, purpose, consumed_at);
CREATE INDEX IF NOT EXISTS idx_tsk_auth_ev_expires ON tsk_auth_email_verification (expires_at);
