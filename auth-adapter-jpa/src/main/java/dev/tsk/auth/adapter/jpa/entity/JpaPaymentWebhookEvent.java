package dev.tsk.auth.adapter.jpa.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.Version;

import java.time.Instant;

/** One gateway event seen by tsk-payments ({@code tsk_payment_webhook_event}, V23), keyed by provider and event id. */
@Entity
@Table(name = "tsk_payment_webhook_event")
public class JpaPaymentWebhookEvent {

    @Id
    @Column(name = "id", updatable = false, nullable = false, length = 300)
    private String id;
    @Version
    @Column(name = "version", nullable = false)
    private long version;
    @Column(name = "state", nullable = false, length = 12)
    private String state;
    @Column(name = "error", length = 200)
    private String error;
    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    public String getId()                    { return id; }
    public void setId(String v)              { this.id = v; }
    public String getState()                 { return state; }
    public void setState(String v)           { this.state = v; }
    public String getError()                 { return error; }
    public void setError(String v)           { this.error = v; }
    public Instant getUpdatedAt()            { return updatedAt; }
    public void setUpdatedAt(Instant v)      { this.updatedAt = v; }
}
