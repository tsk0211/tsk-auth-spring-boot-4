-- Per-user "access tokens issued at or before this moment are void" (see TokenCutoffStore).
-- Kept out of the user table on purpose: apps own their user table and a new column on it would break them.
-- One row per user who ever had their live tokens revoked (for example by an email change).

CREATE TABLE IF NOT EXISTS tsk_auth_token_cutoff (
    user_id       VARCHAR(100) PRIMARY KEY,
    valid_after   ${tsk_timestamp}  NOT NULL
);
