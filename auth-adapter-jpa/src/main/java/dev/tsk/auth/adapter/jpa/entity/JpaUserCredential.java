package dev.tsk.auth.adapter.jpa.entity;

import jakarta.persistence.*;

import java.time.Instant;

/**
 * JPA entity for user_credentials table. Auth module owns this table entirely.
 * Separate from the users table so credentials can be rotated independently.
 */
@Entity
@Table(name = "user_credentials")
public class JpaUserCredential {

    @Id
    @Column(name = "user_id", nullable = false, updatable = false, length = 100)
    private String userId;

    @Column(name = "password_hash")
    private String passwordHash;

    @Column(name = "pin_hash")
    private String pinHash;

    /** AES-encrypted base32 TOTP secret. Encrypted by the adapter before storage. */
    @Column(name = "totp_secret")
    private String totpSecret;

    /** RFC 6238 30-second step index of the last accepted TOTP code. Null if never used. */
    @Column(name = "last_used_totp_step")
    private Long lastUsedTotpStep;

    /** AES-encrypted comma-separated TOTP backup codes. Single-use; consumed codes are removed. */
    @Column(name = "backup_codes")
    private String backupCodes;

    /**
     * SHA-256 hex hash of the raw password-reset token emailed to the user.
     * Null when no reset is in flight. Cleared after successful reset.
     * Added by migration V9.
     */
    @Column(name = "reset_token_hash", unique = true)
    private String resetTokenHash;

    /**
     * Expiry timestamp for the pending reset token.
     * Null when no reset is in flight.
     * Added by migration V9.
     */
    @Column(name = "reset_token_expires_at")
    private Instant resetTokenExpiresAt;

    /**
     * Single-use flag: true once the token has been consumed.
     * Cleared alongside resetTokenHash at the end of a successful reset.
     * Added by migration V9.
     */
    @Column(name = "reset_token_used", nullable = false)
    private boolean resetTokenUsed = false;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    @PrePersist
    @PreUpdate
    void touch() { this.updatedAt = Instant.now(); }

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

    public String getBackupCodes() { return backupCodes; }
    public void setBackupCodes(String backupCodes) { this.backupCodes = backupCodes; }

    public String getResetTokenHash() { return resetTokenHash; }
    public void setResetTokenHash(String resetTokenHash) { this.resetTokenHash = resetTokenHash; }

    public Instant getResetTokenExpiresAt() { return resetTokenExpiresAt; }
    public void setResetTokenExpiresAt(Instant resetTokenExpiresAt) { this.resetTokenExpiresAt = resetTokenExpiresAt; }

    public boolean isResetTokenUsed() { return resetTokenUsed; }
    public void setResetTokenUsed(boolean resetTokenUsed) { this.resetTokenUsed = resetTokenUsed; }

    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
