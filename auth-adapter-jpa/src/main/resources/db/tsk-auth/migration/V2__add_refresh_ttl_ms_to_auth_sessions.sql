-- "Remember me" support: the refresh-token lifetime chosen at login (7 days when remembered,
-- 4 hours otherwise — see AuthOrchestrator) is recorded on the session so a silent rotation via
-- /auth/refresh reuses the same lifetime class instead of upgrading every session to the long TTL
-- on its first rotation. NULL for rows created before this migration; the app falls back to the
-- configured default (tsk.auth.jwt.refresh-expiry-ms) for those.
ALTER TABLE auth_sessions ADD COLUMN IF NOT EXISTS refresh_ttl_ms BIGINT;
