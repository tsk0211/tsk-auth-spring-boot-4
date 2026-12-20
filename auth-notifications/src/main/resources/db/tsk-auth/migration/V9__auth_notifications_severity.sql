-- Severity of a stored notification (EventSeverity name: ZERO / LOW / MEDIUM / CRITICAL), so a UI can badge
-- and filter by it. NULL on rows written before severities existed.
-- Numbering: V8 is the notification-preference table (auth-adapter-jpa); versions must stay unique and
-- ascending across every module that contributes migrations to the shared Flyway location.
ALTER TABLE auth_notifications ADD COLUMN IF NOT EXISTS severity VARCHAR(10);
