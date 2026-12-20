-- Subscription lifecycle: a plan change booked for the end of the period, when the user was asked to pay again after a
-- failed renewal, whether their one free trial is spent, lookups by gateway subscription and by period end (the renewal
-- job), and usage counted against plan quotas.
ALTER TABLE tsk_auth_subscription ADD COLUMN IF NOT EXISTS pending_plan_code VARCHAR(64);
ALTER TABLE tsk_auth_subscription ADD COLUMN IF NOT EXISTS payment_retry_at TIMESTAMPTZ;
ALTER TABLE tsk_auth_subscription ADD COLUMN IF NOT EXISTS trial_used BOOLEAN NOT NULL DEFAULT FALSE;
CREATE INDEX IF NOT EXISTS idx_tsk_auth_subscription_provider ON tsk_auth_subscription (provider, provider_ref);
CREATE INDEX IF NOT EXISTS idx_tsk_auth_subscription_period_end ON tsk_auth_subscription (period_end);

CREATE TABLE IF NOT EXISTS tsk_auth_usage (
    user_id      VARCHAR(100) NOT NULL,
    quota_key    VARCHAR(100) NOT NULL,
    period_start TIMESTAMPTZ  NOT NULL,
    used         BIGINT       NOT NULL,
    updated_at   TIMESTAMPTZ  NOT NULL,
    PRIMARY KEY (user_id, quota_key, period_start)
);
