-- The audit trail (tsk.auth.audit.*): one row per auth event, appended and never updated. Written by
-- JdbcAuditEventStore, read by GET /admin/audit. Keeping it for a limited time is the operator's job (partition by
-- occurred_at, or a scheduled DELETE ... WHERE occurred_at < ...).
CREATE TABLE IF NOT EXISTS tsk_auth_audit_event (
    id          VARCHAR(64)  PRIMARY KEY,
    occurred_at TIMESTAMPTZ  NOT NULL,
    event_type  VARCHAR(60)  NOT NULL,
    severity    VARCHAR(12),
    user_id     VARCHAR(100),
    provider    VARCHAR(50),
    ip_address  VARCHAR(64),
    device_info VARCHAR(512),
    success     BOOLEAN      NOT NULL,
    metadata    TEXT
);
CREATE INDEX IF NOT EXISTS idx_tsk_auth_audit_time ON tsk_auth_audit_event (occurred_at);
CREATE INDEX IF NOT EXISTS idx_tsk_auth_audit_user ON tsk_auth_audit_event (user_id, occurred_at);
CREATE INDEX IF NOT EXISTS idx_tsk_auth_audit_type ON tsk_auth_audit_event (event_type, occurred_at);
