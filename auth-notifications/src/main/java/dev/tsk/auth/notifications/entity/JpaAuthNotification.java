package dev.tsk.auth.notifications.entity;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "auth_notifications", indexes = {
        @Index(name = "idx_notif_user_id",  columnList = "user_id,created_at"),
        @Index(name = "idx_notif_event_id", columnList = "event_id", unique = true)
})
public class JpaAuthNotification {

    @Id
    @Column(name = "id", length = 100, updatable = false, nullable = false)
    private String id;

    @Column(name = "event_id", length = 100, nullable = false, unique = true)
    private String eventId;

    @Column(name = "user_id", length = 100)
    private String userId;

    @Column(name = "event_type", length = 100, nullable = false)
    private String eventType;

    @Column(name = "message", nullable = false, columnDefinition = "TEXT")
    private String message;

    @Column(name = "metadata", columnDefinition = "TEXT")
    private String metadata;   // pre-serialized JSON

    @Column(name = "severity", length = 10)
    private String severity;

    @Column(name = "is_read", nullable = false)
    private boolean read = false;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @PrePersist
    void onCreate() { if (this.createdAt == null) this.createdAt = Instant.now(); }

    public String  getId()                    { return id; }
    public void    setId(String v)            { this.id = v; }

    public String  getEventId()               { return eventId; }
    public void    setEventId(String v)       { this.eventId = v; }

    public String  getUserId()                { return userId; }
    public void    setUserId(String v)        { this.userId = v; }

    public String  getEventType()             { return eventType; }
    public void    setEventType(String v)     { this.eventType = v; }

    public String  getMessage()               { return message; }
    public void    setMessage(String v)       { this.message = v; }

    public String  getMetadata()              { return metadata; }
    public void    setMetadata(String v)      { this.metadata = v; }

    public String  getSeverity()              { return severity; }
    public void    setSeverity(String v)      { this.severity = v; }
    public boolean isRead()                   { return read; }
    public void    setRead(boolean v)         { this.read = v; }

    public Instant getCreatedAt()             { return createdAt; }
    public void    setCreatedAt(Instant v)    { this.createdAt = v; }
}
