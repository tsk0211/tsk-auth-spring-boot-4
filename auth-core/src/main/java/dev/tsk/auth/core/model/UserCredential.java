package dev.tsk.auth.core.model;

import java.time.Instant;

/**
 * Stores per-user credential secrets. Separate from BaseUser so the users table
 * stays clean and credentials can be managed independently.
 *
 * auth-adapter-jpa maps this to the user_credentials table.
 * auth-adapter-mongo maps this to the user_credentials collection.
 */
public class UserCredential {

    private String userId;

    private String passwordHash;

    private String pinHash;

    /**
     * Legacy: a TOTP secret stored here before second factors became {@code Factor} records. The first time
     * the user is seen it moves into a factor and this is cleared; nothing writes it any more.
     */
    private String totpSecret;

    /** Legacy: the replay step that went with {@link #totpSecret}; moves into the factor's counter. */
    private Long lastUsedTotpStep;

    /**
     * AES-encrypted comma-separated backup codes: the account's one set, shared by every second factor.
     * Each code is formatted as "XXXXX-XXXXX" (10 alphanumeric chars with hyphen separator).
     * Null when no codes exist. Codes are single-use — consumed codes are removed from this list.
     */
    private String backupCodesEncrypted;

    /**
     * SHA-256 hex hash of the raw password-reset token sent to the user's email.
     * Null when no reset is pending. Cleared immediately after the reset completes.
     * The adapter (JPA/Mongo) must persist this column.
     */
    private String resetTokenHash;

    /**
     * Expiry timestamp for the pending password-reset token.
     * Null when no reset is pending. Reset tokens are short-lived (15 minutes by default).
     */
    private Instant resetTokenExpiresAt;

    /**
     * Prevents token replay: set to true the moment the reset completes.
     * The adapter should also clear resetTokenHash + resetTokenExpiresAt at the same time.
     * This flag is a safety net in case a concurrent request slips through before the clear.
     */
    private boolean resetTokenUsed = false;

    private Instant updatedAt;

    public UserCredential() {}

    public UserCredential(String userId) {
        this.userId = userId;
    }

    public String getUserId() { return userId; }
    public void setUserId(String userId) { this.userId = userId; }

    public String getPasswordHash() { return passwordHash; }
    public void setPasswordHash(String passwordHash) { this.passwordHash = passwordHash; }

    public String getPinHash() { return pinHash; }
    public void setPinHash(String pinHash) { this.pinHash = pinHash; }

    public String getTotpSecret() { return totpSecret; }
    public void setTotpSecret(String totpSecret) { this.totpSecret = totpSecret; }

    public Long getLastUsedTotpStep() { return lastUsedTotpStep; }
    public void setLastUsedTotpStep(Long lastUsedTotpStep) { this.lastUsedTotpStep = lastUsedTotpStep; }

    public String getBackupCodesEncrypted() { return backupCodesEncrypted; }
    public void setBackupCodesEncrypted(String backupCodesEncrypted) { this.backupCodesEncrypted = backupCodesEncrypted; }

    public String getResetTokenHash() { return resetTokenHash; }
    public void setResetTokenHash(String resetTokenHash) { this.resetTokenHash = resetTokenHash; }

    public Instant getResetTokenExpiresAt() { return resetTokenExpiresAt; }
    public void setResetTokenExpiresAt(Instant resetTokenExpiresAt) { this.resetTokenExpiresAt = resetTokenExpiresAt; }

    public boolean isResetTokenUsed() { return resetTokenUsed; }
    public void setResetTokenUsed(boolean resetTokenUsed) { this.resetTokenUsed = resetTokenUsed; }

    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }

    public boolean hasPassword() { return passwordHash != null && !passwordHash.isBlank(); }
    public boolean hasPin()      { return pinHash != null && !pinHash.isBlank(); }
    public boolean hasTotp()     { return totpSecret != null && !totpSecret.isBlank(); }

    /**
     * Returns true if a password-reset token is currently pending (not yet used/expired).
     * Convenience — callers should still verify expiry separately.
     */
    public boolean hasActiveResetToken() {
        return resetTokenHash != null && !resetTokenHash.isBlank() && !resetTokenUsed;
    }

    /** Atomically invalidates the reset token after a successful password change. */
    public void clearResetToken() {
        this.resetTokenHash       = null;
        this.resetTokenExpiresAt  = null;
        this.resetTokenUsed       = false;   // reset for next cycle (field is cleared anyway)
    }
}
