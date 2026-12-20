package dev.tsk.auth.core.model;

import java.time.Instant;

/**
 * A pending email-ownership proof for one user and one email address.
 *
 * Only hashes are ever stored: {@link #getTokenHash()} is the SHA-256 of the emailed link token,
 * {@link #getCodeHash()} an HMAC of the emailed short code (keyed — a bare hash of a 6-digit code
 * could be brute-forced offline). Either may be null depending on the verification mode; in
 * {@code BOTH} mode a link and a code resolve to the same record.
 *
 * Plain POJO — no JPA/Mongo types, like every other model in this package.
 */
public class EmailVerificationToken {

    /** Verifying the address given at sign-up. Success sends the "your account is ready" message. */
    public static final String PURPOSE_EMAIL_VERIFICATION = "EMAIL_VERIFICATION";
    /** Verifying a new address after the user changed their email. Success does not send the welcome message. */
    public static final String PURPOSE_EMAIL_CHANGE = "EMAIL_CHANGE";
    /** An account created by the owner: the link is handed over by the owner, the code is emailed. Needs both to accept. */
    public static final String PURPOSE_INVITATION = "INVITATION";

    @dev.tsk.auth.core.id.GeneratedId(prefix = "ET", letters = dev.tsk.auth.core.id.IdCase.UPPER)
    private String id;
    private String userId;
    /** The exact address this token was issued for — verification fails if the user's email has since changed. */
    private String email;
    private String purpose = PURPOSE_EMAIL_VERIFICATION;
    private String tokenHash;
    private String codeHash;
    private Instant createdAt;
    /** Expiry of the link token. */
    private Instant expiresAt;
    /** Expiry of the short code (shorter-lived than the link). Null when there is no code. */
    private Instant codeExpiresAt;
    /** Wrong-code attempts so far; the token is burned once this exceeds the configured maximum. */
    private int attempts;
    /** Set when the token is used <i>or</i> superseded/burned. Null = still usable (subject to expiry). */
    private Instant consumedAt;

    public EmailVerificationToken() {}

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }

    public String getUserId() { return userId; }
    public void setUserId(String userId) { this.userId = userId; }

    public String getEmail() { return email; }
    public void setEmail(String email) { this.email = email; }

    public String getPurpose() { return purpose; }
    public void setPurpose(String purpose) { this.purpose = purpose; }

    public String getTokenHash() { return tokenHash; }
    public void setTokenHash(String tokenHash) { this.tokenHash = tokenHash; }

    public String getCodeHash() { return codeHash; }
    public void setCodeHash(String codeHash) { this.codeHash = codeHash; }

    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }

    public Instant getExpiresAt() { return expiresAt; }
    public void setExpiresAt(Instant expiresAt) { this.expiresAt = expiresAt; }

    public Instant getCodeExpiresAt() { return codeExpiresAt; }
    public void setCodeExpiresAt(Instant codeExpiresAt) { this.codeExpiresAt = codeExpiresAt; }

    public int getAttempts() { return attempts; }
    public void setAttempts(int attempts) { this.attempts = attempts; }

    public Instant getConsumedAt() { return consumedAt; }
    public void setConsumedAt(Instant consumedAt) { this.consumedAt = consumedAt; }

    public boolean isConsumed() { return consumedAt != null; }
}
