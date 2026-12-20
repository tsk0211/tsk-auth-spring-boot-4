package dev.tsk.auth.core.model;

import java.time.Duration;
import java.time.Instant;

/**
 * Represents a refresh token session. Auth module owns this entirely.
 * Plain POJO — no JPA/Mongo annotations.
 */
public class AuthSessionModel {

    @dev.tsk.auth.core.id.GeneratedId(prefix = "SE", letters = dev.tsk.auth.core.id.IdCase.UPPER)
    private String id;
    private String userId;
    private Instant expiresAt;
    private boolean revoked;
    private String deviceInfo;
    /** Caller IP at login time — stored for the device list UI. */
    private String ipAddress;
    private Instant createdAt;
    private Instant rotatedAt;
    /** Updated on every successful token refresh — resolution = access token TTL. */
    private Instant lastActiveAt;
    /** Pre-serialized JSON from IpGeolocationService, stored async after login. */
    private String geolocationData;
    /**
     * The refresh-token lifetime (ms) chosen when this session was created — "Remember me" on
     * login maps to the long TTL, off maps to the short one (see AuthOrchestrator). Rotation
     * (refresh()) reuses this same value rather than always re-applying the configured default, so
     * a non-remembered session stays short-lived across silent refreshes instead of quietly
     * upgrading to the long TTL on its first rotation. Null for sessions created before this field
     * existed — callers fall back to the configured default for those.
     */
    private Long refreshTtlMs;

    public AuthSessionModel() {}

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }

    public String getUserId() { return userId; }
    public void setUserId(String userId) { this.userId = userId; }

    public Instant getExpiresAt() { return expiresAt; }
    public void setExpiresAt(Instant expiresAt) { this.expiresAt = expiresAt; }

    public boolean isRevoked() { return revoked; }
    public void setRevoked(boolean revoked) { this.revoked = revoked; }

    public String getDeviceInfo() { return deviceInfo; }
    public void setDeviceInfo(String deviceInfo) { this.deviceInfo = deviceInfo; }

    public String getIpAddress() { return ipAddress; }
    public void setIpAddress(String ipAddress) { this.ipAddress = ipAddress; }

    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }

    public Instant getRotatedAt() { return rotatedAt; }
    public void setRotatedAt(Instant rotatedAt) { this.rotatedAt = rotatedAt; }

    public Instant getLastActiveAt() { return lastActiveAt; }
    public void setLastActiveAt(Instant lastActiveAt) { this.lastActiveAt = lastActiveAt; }

    public String getGeolocationData() { return geolocationData; }
    public void setGeolocationData(String v) { this.geolocationData = v; }

    public Long getRefreshTtlMs() { return refreshTtlMs; }
    public void setRefreshTtlMs(Long refreshTtlMs) { this.refreshTtlMs = refreshTtlMs; }

    public boolean isExpired() {
        return expiresAt != null && Instant.now().isAfter(expiresAt);
    }

    public boolean isInvalid() {
        return revoked || isExpired();
    }

    /**
     * Returns true when the remaining lifetime of this refresh token has fallen
     * below the configured threshold — time to silently rotate it.
     */
    public boolean shouldRotate(long thresholdPercent) {
        if (expiresAt == null || createdAt == null) return false;
        long totalMs     = Duration.between(createdAt, expiresAt).toMillis();
        long remainingMs = Duration.between(Instant.now(), expiresAt).toMillis();
        if (remainingMs <= 0) return true;
        if (totalMs <= 0) return true;   // zero-duration session — always rotate
        long remainingPercent = (remainingMs * 100) / totalMs;
        return remainingPercent <= thresholdPercent;
    }
}
