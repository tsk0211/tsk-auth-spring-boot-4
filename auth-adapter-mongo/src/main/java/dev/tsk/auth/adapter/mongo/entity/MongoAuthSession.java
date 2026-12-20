package dev.tsk.auth.adapter.mongo.entity;

import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;

/** Document for the auth_sessions collection. The auth module owns this collection entirely. */
@Document(collection = "auth_sessions")
public class MongoAuthSession {

    @Id
    private String id;
    private String userId;
    private Instant expiresAt;
    private boolean revoked;
    private String deviceInfo;
    private String ipAddress;
    private Instant createdAt;
    private Instant rotatedAt;
    private Instant lastActiveAt;
    private String geolocationData;
    private Long refreshTtlMs;
    /** Newest refresh-token version issued for the session; null = 0 (a document from before versions existed). */
    private Long refreshVersion;
    /** When refreshVersion last moved; set only by MongoSessionStore.advanceRefreshVersion. */
    private Instant refreshVersionAt;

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
    public void setGeolocationData(String geolocationData) { this.geolocationData = geolocationData; }

    public Long getRefreshVersion() { return refreshVersion; }
    public void setRefreshVersion(Long refreshVersion) { this.refreshVersion = refreshVersion; }
    public Instant getRefreshVersionAt() { return refreshVersionAt; }
    public void setRefreshVersionAt(Instant refreshVersionAt) { this.refreshVersionAt = refreshVersionAt; }
    public Long getRefreshTtlMs() { return refreshTtlMs; }
    public void setRefreshTtlMs(Long refreshTtlMs) { this.refreshTtlMs = refreshTtlMs; }
}
