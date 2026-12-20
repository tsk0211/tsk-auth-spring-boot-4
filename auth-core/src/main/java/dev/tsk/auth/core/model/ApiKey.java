package dev.tsk.auth.core.model;

import java.time.Instant;
import java.util.List;

/**
 * Represents an API key issued to a user or service account.
 *
 * The raw key is returned exactly once at creation and never stored.
 * Only the SHA-256 hash is persisted.
 *
 * Key format: tsk_ak_<32 random chars>
 * The "tsk_ak_" prefix lets the filter identify API keys without a DB lookup.
 */
public class ApiKey {

    @dev.tsk.auth.core.id.GeneratedId(prefix = "AK", letters = dev.tsk.auth.core.id.IdCase.UPPER)
    private String id;
    private String userId;

    /** Human-readable label: "Production", "CI/CD", "Mobile App" */
    private String name;

    /** First 12 chars of the raw key — shown in UI for identification. Never the full key. */
    private String displayPrefix;

    /** SHA-256 hash of the raw key. Used for validation. */
    private String hashedKey;

    /** Null = all scopes allowed. Non-null = restricted to listed scopes. */
    private List<String> scopes;

    /** Null = never expires. */
    private Instant expiresAt;

    private Instant lastUsedAt;
    private Instant createdAt;
    private boolean revoked;

    public ApiKey() {}

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }

    public String getUserId() { return userId; }
    public void setUserId(String userId) { this.userId = userId; }

    public String getName() { return name; }
    public void setName(String name) { this.name = name; }

    public String getDisplayPrefix() { return displayPrefix; }
    public void setDisplayPrefix(String displayPrefix) { this.displayPrefix = displayPrefix; }

    public String getHashedKey() { return hashedKey; }
    public void setHashedKey(String hashedKey) { this.hashedKey = hashedKey; }

    public List<String> getScopes() { return scopes; }
    public void setScopes(List<String> scopes) { this.scopes = scopes; }

    public Instant getExpiresAt() { return expiresAt; }
    public void setExpiresAt(Instant expiresAt) { this.expiresAt = expiresAt; }

    public Instant getLastUsedAt() { return lastUsedAt; }
    public void setLastUsedAt(Instant lastUsedAt) { this.lastUsedAt = lastUsedAt; }

    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }

    public boolean isRevoked() { return revoked; }
    public void setRevoked(boolean revoked) { this.revoked = revoked; }

    public boolean isExpired() {
        return expiresAt != null && Instant.now().isAfter(expiresAt);
    }

    public boolean isValid() {
        return !revoked && !isExpired();
    }
}
