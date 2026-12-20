package dev.tsk.auth.core.model;

import java.time.Instant;
import java.util.List;

/**
 * A machine client that authenticates via OAuth2 Client Credentials grant.
 * No user involved — purely service-to-service.
 *
 * clientId  : generated, public  (e.g. "client_abc123")
 * clientSecret: returned once, stored as SHA-256 hash
 */
public class OAuth2Client {

    @dev.tsk.auth.core.id.GeneratedId(prefix = "OC", letters = dev.tsk.auth.core.id.IdCase.UPPER)
    private String id;
    private String clientId;
    private String hashedSecret;
    private String name;
    private List<String> scopes;
    private boolean active;
    private Instant createdAt;

    public OAuth2Client() {}

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }

    public String getClientId() { return clientId; }
    public void setClientId(String clientId) { this.clientId = clientId; }

    public String getHashedSecret() { return hashedSecret; }
    public void setHashedSecret(String hashedSecret) { this.hashedSecret = hashedSecret; }

    public String getName() { return name; }
    public void setName(String name) { this.name = name; }

    public List<String> getScopes() { return scopes; }
    public void setScopes(List<String> scopes) { this.scopes = scopes; }

    public boolean isActive() { return active; }
    public void setActive(boolean active) { this.active = active; }

    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
