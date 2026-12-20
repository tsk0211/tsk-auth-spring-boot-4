-- Editable email templates (auth-mailer). One row per saved version of a template key.
-- status is DRAFT (at most one per key), PUBLISHED (at most one per key, the live one) or ARCHIVED.
-- With nothing published the application falls back to its built-in templates, so this table can be empty.
-- Numbering: V9 = auth_notifications.severity (auth-notifications).

CREATE TABLE IF NOT EXISTS tsk_auth_email_template (
    id            VARCHAR(140) PRIMARY KEY,
    template_key  VARCHAR(100) NOT NULL,
    version       INT          NOT NULL,
    status        VARCHAR(12)  NOT NULL,
    subject       VARCHAR(500) NOT NULL,
    html          ${tsk_text},
    body_text     ${tsk_text},
    updated_by    VARCHAR(100),
    updated_at    ${tsk_timestamp}  NOT NULL,
    published_by  VARCHAR(100),
    published_at  ${tsk_timestamp},
    CONSTRAINT uq_tsk_auth_email_template UNIQUE (template_key, version)
);

CREATE INDEX idx_tsk_auth_email_template_status ON tsk_auth_email_template (template_key, status);
