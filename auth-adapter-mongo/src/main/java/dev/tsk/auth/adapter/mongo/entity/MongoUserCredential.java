package dev.tsk.auth.adapter.mongo.entity;

import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;

/**
 * Document for the user_credentials collection. Separate from the users collection so credentials
 * can be rotated independently. The auth module owns this collection entirely.
 */
@Document(collection = "user_credentials")
public class MongoUserCredential {

    @Id
    private String userId;
    private String passwordHash;
    private String pinHash;

    /** AES-encrypted base32 TOTP secret. Encrypted before it reaches the adapter. */
    private String totpSecret;

    /** AES-encrypted comma-separated TOTP backup codes. Single-use; consumed codes are removed. */
    private String backupCodes;

    /** SHA-256 hex hash of the emailed password-reset token. Absent when no reset is in flight. */
    private String resetTokenHash;
    private Instant resetTokenExpiresAt;
    private boolean resetTokenUsed;

    /** RFC 6238 30-second step index of the last accepted TOTP code (replay protection). Absent = none yet. */
    private Long lastUsedTotpStep;

    private Instant updatedAt;

    public String getUserId() { return userId; }
    public void setUserId(String userId) { this.userId = userId; }

    public String getPasswordHash() { return passwordHash; }
    public void setPasswordHash(String passwordHash) { this.passwordHash = passwordHash; }

    public String getPinHash() { return pinHash; }
    public void setPinHash(String pinHash) { this.pinHash = pinHash; }

    public String getTotpSecret() { return totpSecret; }
    public void setTotpSecret(String totpSecret) { this.totpSecret = totpSecret; }

    public String getBackupCodes() { return backupCodes; }
    public void setBackupCodes(String backupCodes) { this.backupCodes = backupCodes; }

    public String getResetTokenHash() { return resetTokenHash; }
    public void setResetTokenHash(String resetTokenHash) { this.resetTokenHash = resetTokenHash; }

    public Instant getResetTokenExpiresAt() { return resetTokenExpiresAt; }
    public void setResetTokenExpiresAt(Instant resetTokenExpiresAt) { this.resetTokenExpiresAt = resetTokenExpiresAt; }

    public boolean isResetTokenUsed() { return resetTokenUsed; }
    public void setResetTokenUsed(boolean resetTokenUsed) { this.resetTokenUsed = resetTokenUsed; }

    public Long getLastUsedTotpStep() { return lastUsedTotpStep; }
    public void setLastUsedTotpStep(Long lastUsedTotpStep) { this.lastUsedTotpStep = lastUsedTotpStep; }

    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
