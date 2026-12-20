-- TEST-ONLY variant of the real V12 migration (src/main/resources); only TIMESTAMPTZ -> TIMESTAMP for H2.

CREATE TABLE IF NOT EXISTS tsk_auth_factor (
    id           VARCHAR(100) PRIMARY KEY,
    user_id      VARCHAR(100) NOT NULL,
    type         VARCHAR(30)  NOT NULL,
    status       VARCHAR(10)  NOT NULL,
    label        VARCHAR(100),
    data         JSON,
    counter      BIGINT,
    created_at   TIMESTAMP    NOT NULL,
    last_used_at TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_factor_user_id ON tsk_auth_factor (user_id);
