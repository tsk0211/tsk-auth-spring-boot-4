package dev.tsk.auth.adapter.jpa.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.IdClass;
import jakarta.persistence.Table;

import java.io.Serializable;
import java.time.Instant;
import java.util.Objects;

/** An external account attached to a user (tsk_auth_user_identity). The external account is the key: it belongs to one user only. */
@Entity
@Table(name = "tsk_auth_user_identity")
@IdClass(JpaLinkedIdentity.Key.class)
public class JpaLinkedIdentity {

    @Id
    @Column(name = "provider", length = 50, nullable = false, updatable = false)
    private String provider;

    @Id
    @Column(name = "provider_id", length = 200, nullable = false, updatable = false)
    private String providerId;

    @Column(name = "user_id", length = 100, nullable = false)
    private String userId;

    @Column(name = "linked_at", nullable = false)
    private Instant linkedAt;

    public String getProvider() { return provider; }
    public void setProvider(String provider) { this.provider = provider; }

    public String getProviderId() { return providerId; }
    public void setProviderId(String providerId) { this.providerId = providerId; }

    public String getUserId() { return userId; }
    public void setUserId(String userId) { this.userId = userId; }

    public Instant getLinkedAt() { return linkedAt; }
    public void setLinkedAt(Instant linkedAt) { this.linkedAt = linkedAt; }

    public static class Key implements Serializable {
        private String provider;
        private String providerId;

        public Key() {}
        public Key(String provider, String providerId) { this.provider = provider; this.providerId = providerId; }

        @Override public boolean equals(Object o) {
            return o instanceof Key k && Objects.equals(provider, k.provider) && Objects.equals(providerId, k.providerId);
        }
        @Override public int hashCode() { return Objects.hash(provider, providerId); }
    }
}
