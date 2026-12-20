-- External identities attached to users (see IdentityStore): a user can have several (Google, GitHub, ...) next to a
-- password. Replaces the single provider/provider_id pair on the user table, which stays in place unused:
-- apps own their user table, so nothing is dropped from it.
-- The external account is the key, so it can belong to one user only; that is the race guard for two simultaneous
-- first logins.
CREATE TABLE IF NOT EXISTS tsk_auth_user_identity (
    provider    VARCHAR(50)  NOT NULL,
    provider_id VARCHAR(200) NOT NULL,
    user_id     VARCHAR(100) NOT NULL,
    linked_at   TIMESTAMPTZ  NOT NULL,
    PRIMARY KEY (provider, provider_id)
);

CREATE INDEX IF NOT EXISTS idx_user_identity_user_id ON tsk_auth_user_identity (user_id);

-- Carry over what the old single slot held. Only the table tsk-auth itself creates is known here; an app with its own
-- user table copies its (provider, provider_id) rows the same way.
INSERT INTO tsk_auth_user_identity (provider, provider_id, user_id, linked_at)
SELECT provider, provider_id, id, COALESCE(updated_at, NOW())
FROM tsk_auth_users
WHERE provider IS NOT NULL AND provider_id IS NOT NULL AND provider <> 'local'
ON CONFLICT DO NOTHING;
