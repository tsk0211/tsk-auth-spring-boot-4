-- Enrolled second factors (see FactorStore): one row per authenticator app, email address, security key or phone.
-- Type-specific values sit in the JSON "data" column; secrets in it are encrypted by the provider.
-- "counter" is the replay guard (last accepted TOTP step / WebAuthn signature counter).
-- TOTP secrets that predate this table stay on user_credentials and are moved into a factor row the
-- first time that user is seen (done in Java so the new row gets a proper generated id).

CREATE TABLE IF NOT EXISTS tsk_auth_factor (
    id           VARCHAR(100) PRIMARY KEY,
    user_id      VARCHAR(100) NOT NULL,
    type         VARCHAR(30)  NOT NULL,
    status       VARCHAR(10)  NOT NULL,
    label        VARCHAR(100),
    data         JSON,
    counter      BIGINT,
    created_at   TIMESTAMPTZ  NOT NULL,
    last_used_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_factor_user_id ON tsk_auth_factor (user_id);
