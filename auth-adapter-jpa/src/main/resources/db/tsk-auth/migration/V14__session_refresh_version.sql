-- Refresh-token reuse detection that survives restarts and works across instances: the version of the newest refresh
-- token issued for a session lives on the session row and is moved by one conditional UPDATE (see
-- JpaAuthSessionRepository.advanceRefreshVersion). Rows from before this migration start at 0; a token carrying a higher
-- version is adopted on its first use, so nobody is signed out by the upgrade.
ALTER TABLE auth_sessions ADD COLUMN IF NOT EXISTS refresh_version BIGINT NOT NULL DEFAULT 0;
