-- When a session's refresh-token version last moved (set by the same conditional UPDATE as refresh_version, see
-- JpaAuthSessionRepository.advanceRefreshVersion). It is what the refresh grace window reads: a token replaced within
-- tsk.auth.session.refresh-reuse-grace is a concurrent or retried refresh, not theft. Rows from before this migration
-- have no value and simply get no grace until their next refresh.
ALTER TABLE auth_sessions ADD COLUMN IF NOT EXISTS refresh_version_at TIMESTAMPTZ;
