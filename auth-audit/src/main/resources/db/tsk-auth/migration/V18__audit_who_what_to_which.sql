-- The audit trail answers "who did what, to which thing, in which scope, and from what to what" (tsk.auth.audit.*).
-- Adds to V17: the actor, the action, the thing acted on, the scope it happened in, the outcome, the request and session it
-- came from and the field-level changes. (The AUDITOR role and the system:audit-export permission are created by the audit module
-- at start-up, through RolePermissionPort, so they work the same for JPA and Mongo.)
-- Rows written before this migration keep their old columns; the new ones are NULL (outcome is filled in from success).
ALTER TABLE tsk_auth_audit_event ADD COLUMN actor_id     VARCHAR(100);
ALTER TABLE tsk_auth_audit_event ADD COLUMN actor_type   VARCHAR(12);
ALTER TABLE tsk_auth_audit_event ADD COLUMN action       VARCHAR(100);
ALTER TABLE tsk_auth_audit_event ADD COLUMN subject_type VARCHAR(60);
ALTER TABLE tsk_auth_audit_event ADD COLUMN subject_id   VARCHAR(100);
ALTER TABLE tsk_auth_audit_event ADD COLUMN scope_id     VARCHAR(100);
ALTER TABLE tsk_auth_audit_event ADD COLUMN outcome      VARCHAR(10);
ALTER TABLE tsk_auth_audit_event ADD COLUMN request_id   VARCHAR(64);
ALTER TABLE tsk_auth_audit_event ADD COLUMN session_id   VARCHAR(100);
ALTER TABLE tsk_auth_audit_event ADD COLUMN changes      ${tsk_text};

UPDATE tsk_auth_audit_event SET outcome = CASE WHEN success THEN 'SUCCESS' ELSE 'FAILED' END WHERE outcome IS NULL;

CREATE INDEX idx_tsk_auth_audit_actor   ON tsk_auth_audit_event (actor_id, occurred_at);
CREATE INDEX idx_tsk_auth_audit_subject ON tsk_auth_audit_event (subject_type, subject_id, occurred_at);
CREATE INDEX idx_tsk_auth_audit_scope   ON tsk_auth_audit_event (scope_id, occurred_at);
CREATE INDEX idx_tsk_auth_audit_action  ON tsk_auth_audit_event (action, occurred_at);
