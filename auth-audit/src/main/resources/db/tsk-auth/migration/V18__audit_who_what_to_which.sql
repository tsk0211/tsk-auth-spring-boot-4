-- The audit trail answers "who did what, to which thing, in which scope, and from what to what" (tsk.auth.audit.*).
-- Adds to V17: the actor, the action, the thing acted on, the scope it happened in, the outcome, the request and session it
-- came from and the field-level changes. (The AUDITOR role and the system:audit-export permission are created by the audit module
-- at start-up, through RolePermissionPort, so they work the same for JPA and Mongo.)
-- Rows written before this migration keep their old columns; the new ones are NULL (outcome is filled in from success).
ALTER TABLE tsk_auth_audit_event ADD COLUMN IF NOT EXISTS actor_id     VARCHAR(100);
ALTER TABLE tsk_auth_audit_event ADD COLUMN IF NOT EXISTS actor_type   VARCHAR(12);
ALTER TABLE tsk_auth_audit_event ADD COLUMN IF NOT EXISTS action       VARCHAR(100);
ALTER TABLE tsk_auth_audit_event ADD COLUMN IF NOT EXISTS subject_type VARCHAR(60);
ALTER TABLE tsk_auth_audit_event ADD COLUMN IF NOT EXISTS subject_id   VARCHAR(100);
ALTER TABLE tsk_auth_audit_event ADD COLUMN IF NOT EXISTS scope_id     VARCHAR(100);
ALTER TABLE tsk_auth_audit_event ADD COLUMN IF NOT EXISTS outcome      VARCHAR(10);
ALTER TABLE tsk_auth_audit_event ADD COLUMN IF NOT EXISTS request_id   VARCHAR(64);
ALTER TABLE tsk_auth_audit_event ADD COLUMN IF NOT EXISTS session_id   VARCHAR(100);
ALTER TABLE tsk_auth_audit_event ADD COLUMN IF NOT EXISTS changes      TEXT;

UPDATE tsk_auth_audit_event SET outcome = CASE WHEN success THEN 'SUCCESS' ELSE 'FAILED' END WHERE outcome IS NULL;

CREATE INDEX IF NOT EXISTS idx_tsk_auth_audit_actor   ON tsk_auth_audit_event (actor_id, occurred_at);
CREATE INDEX IF NOT EXISTS idx_tsk_auth_audit_subject ON tsk_auth_audit_event (subject_type, subject_id, occurred_at);
CREATE INDEX IF NOT EXISTS idx_tsk_auth_audit_scope   ON tsk_auth_audit_event (scope_id, occurred_at);
CREATE INDEX IF NOT EXISTS idx_tsk_auth_audit_action  ON tsk_auth_audit_event (action, occurred_at);
