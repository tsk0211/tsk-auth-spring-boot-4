-- Per-user notification settings: the lowest event severity worth an email ("email me at this level or above").
-- Kept out of the user table on purpose — apps own their user table and a new column on it would break them.
-- email_min_severity is LOW, MEDIUM or CRITICAL; CRITICAL events are emailed regardless (see EmailAlertPolicy).
-- Numbering: V6 = email verification, V7 = TOTP replay step, V9 = auth_notifications.severity (auth-notifications).

CREATE TABLE IF NOT EXISTS tsk_auth_notification_preference (
    user_id            VARCHAR(100) PRIMARY KEY,
    email_min_severity VARCHAR(10)  NOT NULL,
    updated_at         ${tsk_timestamp}  NOT NULL
);
