-- TOTP replay protection: the RFC 6238 30-second step index of the last accepted TOTP code.
-- A code is accepted only if its step is strictly newer than this value (see TotpMfaProvider and
-- CredentialStore#advanceLastUsedTotpStep). NULL = no TOTP code accepted yet.
-- Numbering: V5 is auth-notifications' table and V6 the email-verification table, and Flyway rejects a
-- migration numbered below one a database has already applied — so this must stay above V6.
ALTER TABLE user_credentials ADD COLUMN IF NOT EXISTS last_used_totp_step BIGINT;
