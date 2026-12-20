package dev.tsk.auth.adapter.mongo.entity;

import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;

/**
 * Ephemeral multi-step auth state. {@code expiresAt} carries a TTL index (created by
 * MongoAuthSchemaInitializer), so Mongo purges expired documents itself — the store also checks
 * expiry on read because the TTL monitor only runs about once a minute.
 */
@Document(collection = "auth_state")
public class MongoAuthState {

    @Id
    private String key;
    private String value;
    private Instant expiresAt;

    public MongoAuthState() {}

    public MongoAuthState(String key, String value, Instant expiresAt) {
        this.key = key;
        this.value = value;
        this.expiresAt = expiresAt;
    }

    public String getKey() { return key; }
    public void setKey(String key) { this.key = key; }

    public String getValue() { return value; }
    public void setValue(String value) { this.value = value; }

    public Instant getExpiresAt() { return expiresAt; }
    public void setExpiresAt(Instant expiresAt) { this.expiresAt = expiresAt; }
}
