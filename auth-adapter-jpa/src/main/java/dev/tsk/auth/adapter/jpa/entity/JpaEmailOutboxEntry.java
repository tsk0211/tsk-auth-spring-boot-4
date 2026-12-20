package dev.tsk.auth.adapter.jpa.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;

import java.time.Instant;

/**
 * One row of the email outbox ({@code tsk_email_outbox}, migration V20). Plain columns, no tsk-email types, so the
 * entity loads even when tsk-email is not on the classpath. {@code payload} holds the message (links and codes) and
 * is cleared once sent; it is never part of {@link #toString()}.
 */
@Entity
@Table(name = "tsk_email_outbox", indexes = {
        @Index(name = "idx_tsk_email_outbox_due",     columnList = "status,next_attempt_at"),
        @Index(name = "idx_tsk_email_outbox_lease",   columnList = "status,lease_until"),
        @Index(name = "idx_tsk_email_outbox_updated", columnList = "status,updated_at")
})
public class JpaEmailOutboxEntry {

    @Id
    @Column(name = "id", updatable = false, nullable = false, length = 36)
    private String id;

    @Column(name = "status", nullable = false, length = 10)
    private String status;

    @Column(name = "payload", columnDefinition = "TEXT")
    private String payload;

    @Column(name = "message_type", length = 80)
    private String messageType;

    @Column(name = "subject", length = 998)
    private String subject;

    @Column(name = "masked_recipient", length = 320)
    private String maskedRecipient;

    @Column(name = "attempts", nullable = false)
    private int attempts;

    @Column(name = "next_attempt_at", nullable = false)
    private Instant nextAttemptAt;

    @Column(name = "lease_until")
    private Instant leaseUntil;

    @Column(name = "last_error", length = 200)
    private String lastError;

    @Column(name = "bounce_type", length = 10)
    private String bounceType;

    @Column(name = "bounce_reason", length = 200)
    private String bounceReason;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public String getPayload() { return payload; }
    public void setPayload(String payload) { this.payload = payload; }
    public String getMessageType() { return messageType; }
    public void setMessageType(String messageType) { this.messageType = messageType; }
    public String getSubject() { return subject; }
    public void setSubject(String subject) { this.subject = subject; }
    public String getMaskedRecipient() { return maskedRecipient; }
    public void setMaskedRecipient(String maskedRecipient) { this.maskedRecipient = maskedRecipient; }
    public int getAttempts() { return attempts; }
    public void setAttempts(int attempts) { this.attempts = attempts; }
    public Instant getNextAttemptAt() { return nextAttemptAt; }
    public void setNextAttemptAt(Instant nextAttemptAt) { this.nextAttemptAt = nextAttemptAt; }
    public Instant getLeaseUntil() { return leaseUntil; }
    public void setLeaseUntil(Instant leaseUntil) { this.leaseUntil = leaseUntil; }
    public String getLastError() { return lastError; }
    public void setLastError(String lastError) { this.lastError = lastError; }
    public String getBounceType() { return bounceType; }
    public void setBounceType(String bounceType) { this.bounceType = bounceType; }
    public String getBounceReason() { return bounceReason; }
    public void setBounceReason(String bounceReason) { this.bounceReason = bounceReason; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }

    @Override
    public String toString() {
        return "JpaEmailOutboxEntry[" + id + ", " + status + ", attempts=" + attempts + "]";
    }
}
