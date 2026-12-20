-- The agent service's own table. The auth tables are created by the library's own Flyway
-- (history table flyway_schema_history_auth); this service keeps a separate history table.
CREATE TABLE agents (
    id          VARCHAR(100) PRIMARY KEY,
    name        VARCHAR(80)  NOT NULL,
    prompt      TEXT,
    owner_id    VARCHAR(100) NOT NULL,
    created_at  TIMESTAMPTZ  NOT NULL,
    updated_at  TIMESTAMPTZ  NOT NULL
);

CREATE INDEX idx_agents_owner ON agents (owner_id);
