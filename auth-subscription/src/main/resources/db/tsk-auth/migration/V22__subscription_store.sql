-- Subscription store mode (tsk.auth.subscription.plans-source=store): plans with immutable versions, one subscription
-- per user with its change history, and small settings admins change at runtime (enforcement mode, payments switch).
CREATE TABLE IF NOT EXISTS tsk_auth_plan (
    code            VARCHAR(64)  PRIMARY KEY,
    status          VARCHAR(16)  NOT NULL,
    current_version INT          NOT NULL,
    updated_at      ${tsk_timestamp}  NOT NULL
);

-- limits: the SubscriptionPlan as JSON; prices: a JSON array of {currency, amountMinor, interval, intervalCount}.
CREATE TABLE IF NOT EXISTS tsk_auth_plan_version (
    code       VARCHAR(64)  NOT NULL,
    version    INT          NOT NULL,
    limits     ${tsk_text}         NOT NULL,
    prices     ${tsk_text}         NOT NULL,
    created_by VARCHAR(100),
    created_at ${tsk_timestamp}  NOT NULL,
    PRIMARY KEY (code, version)
);

CREATE TABLE IF NOT EXISTS tsk_auth_subscription (
    user_id              VARCHAR(100) PRIMARY KEY,
    plan_code            VARCHAR(64)  NOT NULL,
    plan_version         INT          NOT NULL,
    status               VARCHAR(16)  NOT NULL,
    period_start         ${tsk_timestamp},
    period_end           ${tsk_timestamp},
    grace_until          ${tsk_timestamp},
    cancel_at_period_end BOOLEAN      NOT NULL DEFAULT FALSE,
    provider             VARCHAR(40),
    provider_ref         VARCHAR(200),
    last_event_at        ${tsk_timestamp},
    row_version          BIGINT       NOT NULL,
    updated_at           ${tsk_timestamp}  NOT NULL
);
CREATE INDEX idx_tsk_auth_subscription_plan ON tsk_auth_subscription (plan_code, plan_version);

CREATE TABLE IF NOT EXISTS tsk_auth_subscription_event (
    id          VARCHAR(64)  PRIMARY KEY,
    user_id     VARCHAR(100) NOT NULL,
    occurred_at ${tsk_timestamp}  NOT NULL,
    source      VARCHAR(40)  NOT NULL,
    actor       VARCHAR(100),
    reason      VARCHAR(500),
    from_plan   VARCHAR(80),
    to_plan     VARCHAR(80),
    from_status VARCHAR(16),
    to_status   VARCHAR(16)
);
CREATE INDEX idx_tsk_auth_subscription_event_user ON tsk_auth_subscription_event (user_id, occurred_at);

CREATE TABLE IF NOT EXISTS tsk_auth_runtime_setting (
    setting_key   VARCHAR(200)  PRIMARY KEY,
    setting_value VARCHAR(2000),
    updated_by    VARCHAR(100),
    updated_at    ${tsk_timestamp}   NOT NULL
);
