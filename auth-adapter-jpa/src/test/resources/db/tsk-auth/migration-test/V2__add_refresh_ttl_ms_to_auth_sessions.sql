-- TEST-ONLY variant of the real V2 migration (src/main/resources) — see V1's header for why this
-- location exists. BIGINT is identical between H2 and Postgres, so no adjustment needed here.
ALTER TABLE auth_sessions ADD COLUMN IF NOT EXISTS refresh_ttl_ms BIGINT;
