-- TSK Auth — Notifications table (auth-notifications module)
--
-- Stores processed auth events as user-facing notifications, written either by
-- KafkaNotificationListener (Kafka path) or DbNotificationEventPublisher (direct-DB path).
-- Idempotent on event_id — redelivery of the same event (Kafka retry topics) is safely ignored.
-- TTL: rows older than 30 days should be archived or deleted by a scheduled job:
--   DELETE FROM auth_notifications WHERE created_at < NOW() - INTERVAL '30 days';

CREATE TABLE IF NOT EXISTS auth_notifications (
    id          VARCHAR(100) PRIMARY KEY,
    event_id    VARCHAR(100) NOT NULL UNIQUE,    -- idempotency dedup key
    user_id     VARCHAR(100),                    -- NULL = platform-level notification
    event_type  VARCHAR(100) NOT NULL,
    message     TEXT         NOT NULL,
    metadata    TEXT,                            -- JSON blob (portable, avoids jsonb)
    read        BOOLEAN      NOT NULL DEFAULT FALSE,
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_notif_user_id  ON auth_notifications (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_notif_event_id ON auth_notifications (event_id);
CREATE INDEX IF NOT EXISTS idx_notif_platform ON auth_notifications (created_at DESC)
    WHERE user_id IS NULL;
