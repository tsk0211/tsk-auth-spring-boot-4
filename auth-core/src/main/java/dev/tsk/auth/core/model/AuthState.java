package dev.tsk.auth.core.model;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;

/**
 * Tracks the lifecycle of a multi-step authentication flow.
 * Stored in AuthStateStore with a TTL. Replaces the old LoginChallenge model.
 *
 * Must remain a plain serializable POJO — no Spring or JPA types.
 * Redis serialization depends on this.
 */
public class AuthState {

    /** Unique state ID — used as the key in AuthStateStore. */
    @dev.tsk.auth.core.id.GeneratedId(prefix = "ls", letters = dev.tsk.auth.core.id.IdCase.LOWER)
    private String id;

    /** Resolved user ID after identify step. Null until user is identified. */
    private String userId;

    /**
     * Current step in the flow.
     * PRIMARY        → waiting for primary credential
     * MFA_PENDING    → primary verified, waiting for second factor
     */
    private String step = Step.PRIMARY;

    /** Which primary provider is being used: PASSWORD | PIN | MAGIC_LINK | EMAIL_OTP | SMS_OTP | OAUTH2 */
    private String primaryType;

    /** Type of the factor challenged: TOTP, WEBAUTHN, EMAIL, SMS | null (no MFA) */
    private String mfaType;

    private boolean primaryVerified = false;

    private String deviceInfo;

    private String ipAddress;

    private Instant expiresAt;

    /** Provider-specific metadata (e.g. OTP hash, magic link token, OAuth2 state). */
    private Map<String, String> metadata = new HashMap<>();

    public static final class Step {
        public static final String PRIMARY     = "PRIMARY";
        public static final String MFA_PENDING = "MFA_PENDING";
        private Step() {}
    }

    public AuthState() {}

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }

    public String getUserId() { return userId; }
    public void setUserId(String userId) { this.userId = userId; }

    public String getStep() { return step; }
    public void setStep(String step) { this.step = step; }

    public String getPrimaryType() { return primaryType; }
    public void setPrimaryType(String primaryType) { this.primaryType = primaryType; }

    public String getMfaType() { return mfaType; }
    public void setMfaType(String mfaType) { this.mfaType = mfaType; }

    public boolean isPrimaryVerified() { return primaryVerified; }
    public void setPrimaryVerified(boolean primaryVerified) { this.primaryVerified = primaryVerified; }

    public String getDeviceInfo() { return deviceInfo; }
    public void setDeviceInfo(String deviceInfo) { this.deviceInfo = deviceInfo; }

    public String getIpAddress() { return ipAddress; }
    public void setIpAddress(String ipAddress) { this.ipAddress = ipAddress; }

    public Instant getExpiresAt() { return expiresAt; }
    public void setExpiresAt(Instant expiresAt) { this.expiresAt = expiresAt; }

    public Map<String, String> getMetadata() { return metadata; }
    public void setMetadata(Map<String, String> metadata) { this.metadata = metadata; }

    public void putMeta(String key, String value) { this.metadata.put(key, value); }
    public String getMeta(String key) { return this.metadata.get(key); }

    public boolean isExpired() {
        return expiresAt != null && Instant.now().isAfter(expiresAt);
    }
}
