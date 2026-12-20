package dev.tsk.auth.adapter.jpa.entity;

import jakarta.persistence.*;

import java.time.Instant;

/**
 * JPA entity for auth_sessions table. Auth module owns this table entirely.
 */
@Entity
@Table(name = "auth_sessions", indexes = {
        @Index(name = "idx_as_user_id",        columnList = "user_id"),
        @Index(name = "idx_as_expires_revoked", columnList = "expires_at,revoked")
})
public class JpaAuthSession {

    @Id
    @Column(name = "id", updatable = false, nullable = false, length = 100)
    private String id;

    @Column(name = "user_id", nullable = false, length = 100)
    private String userId;

    @Column(name = "expires_at", nullable = false)
    private Instant expiresAt;

    @Column(name = "revoked", nullable = false)
    private boolean revoked = false;

    @Column(name = "device_info")
    private String deviceInfo;

    @Column(name = "ip_address", length = 45)
    private String ipAddress;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "rotated_at")
    private Instant rotatedAt;

    @Column(name = "last_active_at")
    private Instant lastActiveAt;

    @Column(name = "geolocation_data", columnDefinition = "TEXT")
    private String geolocationData;

    @Column(name = "refresh_ttl_ms")
    private Long refreshTtlMs;

    /**
     * The version of the newest refresh token issued for this session. Moved only by the conditional update in
     * {@code JpaAuthSessionRepository.advanceRefreshVersion}; never by an entity save (hence updatable = false), so
     * writing the row back can never rewind it.
     */
    @Column(name = "refresh_version", nullable = false, updatable = false)
    private long refreshVersion;

    /** When {@link #refreshVersion} last moved; set only by the same conditional update, read for the grace window. */
    @Column(name = "refresh_version_at", insertable = false, updatable = false)
    private Instant refreshVersionAt;

    @PrePersist
    void onCreate() { this.createdAt = Instant.now(); }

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

    public long getRefreshVersion() { return refreshVersion; }
    public void setRefreshVersion(long refreshVersion) { this.refreshVersion = refreshVersion; }
    public Long getRefreshTtlMs() { return refreshTtlMs; }
    public void setRefreshTtlMs(Long refreshTtlMs) { this.refreshTtlMs = refreshTtlMs; }
}
