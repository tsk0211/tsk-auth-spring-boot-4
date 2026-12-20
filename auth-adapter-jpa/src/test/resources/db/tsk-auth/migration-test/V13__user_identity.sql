-- TEST-ONLY variant of the real V13 migration (src/main/resources): TIMESTAMPTZ -> TIMESTAMP for H2, and no
-- carry-over INSERT (the test schema starts empty).

CREATE TABLE IF NOT EXISTS tsk_auth_user_identity (
    provider    VARCHAR(50)  NOT NULL,
    provider_id VARCHAR(200) NOT NULL,
    user_id     VARCHAR(100) NOT NULL,
    linked_at   TIMESTAMP    NOT NULL,
    PRIMARY KEY (provider, provider_id)
);

CREATE INDEX IF NOT EXISTS idx_user_identity_user_id ON tsk_auth_user_identity (user_id);
