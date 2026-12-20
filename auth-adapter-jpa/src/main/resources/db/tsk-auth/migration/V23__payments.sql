-- Payments of tsk-payments (tsk.payments.store=jpa). Created always, like the email outbox, so schema validation passes
-- whether or not an application uses payments. V22 belongs to auth-subscription, which shares this Flyway location.
--
-- Amounts are integer minor units (paise, cents) with an ISO currency. provider + provider_order_id is fixed when the
-- gateway order is opened and is the only way a gateway event finds its payment. version makes every change conditional.
-- No card data, keys or webhook bodies are stored.

CREATE TABLE IF NOT EXISTS tsk_payment (
    id                  VARCHAR(36)   PRIMARY KEY,
    version             BIGINT        NOT NULL DEFAULT 0,
    buyer_id            VARCHAR(200)  NOT NULL,
    item_type           VARCHAR(80)   NOT NULL,
    item_id             VARCHAR(200)  NOT NULL,
    quantity            INT           NOT NULL,
    title               VARCHAR(300),
    currency            VARCHAR(3)    NOT NULL,
    amount_minor        BIGINT        NOT NULL,
    flow                VARCHAR(20)   NOT NULL,
    methods             VARCHAR(200),
    provider            VARCHAR(40)   NOT NULL,
    mode                VARCHAR(10)   NOT NULL,
    provider_order_id   VARCHAR(200),
    provider_payment_id VARCHAR(200),
    status              VARCHAR(20)   NOT NULL,
    checkout_url        VARCHAR(1000),
    qr_image_url        VARCHAR(1000),
    expires_at          TIMESTAMPTZ,
    created_at          TIMESTAMPTZ   NOT NULL,
    updated_at          TIMESTAMPTZ   NOT NULL,
    failure_reason      VARCHAR(200),
    granted             BOOLEAN       NOT NULL DEFAULT FALSE,
    attributes          TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_tsk_payment_order   ON tsk_payment (provider, provider_order_id);
CREATE INDEX        IF NOT EXISTS idx_tsk_payment_gateway ON tsk_payment (provider, provider_payment_id);
CREATE INDEX        IF NOT EXISTS idx_tsk_payment_buyer   ON tsk_payment (buyer_id, created_at);
CREATE INDEX        IF NOT EXISTS idx_tsk_payment_status  ON tsk_payment (status, expires_at);

CREATE TABLE IF NOT EXISTS tsk_payment_webhook_event (
    id         VARCHAR(300) PRIMARY KEY,
    version    BIGINT       NOT NULL DEFAULT 0,
    state      VARCHAR(12)  NOT NULL,
    error      VARCHAR(200),
    updated_at TIMESTAMPTZ  NOT NULL
);

CREATE TABLE IF NOT EXISTS tsk_payment_setting (
    setting_key   VARCHAR(120) PRIMARY KEY,
    setting_value VARCHAR(500),
    updated_by    VARCHAR(200),
    updated_at    TIMESTAMPTZ  NOT NULL
);
