-- Email outbox (tsk-email, tsk.email.outbox.store=jpa). One row per message waiting, being sent, sent or given up on.
--
-- payload is the JSON of the whole message (it can hold a verification link or code), cleared once the message is
-- sent. last_error and bounce_reason hold only a provider name and an exception class or status.
-- A worker claims a row by a conditional UPDATE to status 'SENDING' with lease_until; when the lease runs out the
-- row is due again, so a crashed worker's messages are not lost (they may be sent twice).
-- V18 and V19 belong to auth-audit, which shares this Flyway location.

CREATE TABLE IF NOT EXISTS tsk_email_outbox (
    id               VARCHAR(36)  PRIMARY KEY,
    status           VARCHAR(10)  NOT NULL,
    payload          TEXT,
    message_type     VARCHAR(80),
    subject          VARCHAR(998),
    masked_recipient VARCHAR(320),
    attempts         INT          NOT NULL DEFAULT 0,
    next_attempt_at  TIMESTAMPTZ  NOT NULL,
    lease_until      TIMESTAMPTZ,
    last_error       VARCHAR(200),
    bounce_type      VARCHAR(10),
    bounce_reason    VARCHAR(200),
    created_at       TIMESTAMPTZ  NOT NULL,
    updated_at       TIMESTAMPTZ  NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_tsk_email_outbox_due     ON tsk_email_outbox (status, next_attempt_at);
CREATE INDEX IF NOT EXISTS idx_tsk_email_outbox_lease   ON tsk_email_outbox (status, lease_until);
CREATE INDEX IF NOT EXISTS idx_tsk_email_outbox_updated ON tsk_email_outbox (status, updated_at);
