package dev.tsk.auth.core.model;

import java.time.Instant;
import java.util.Map;

/**
 * A stored notification record — persisted in auth_notifications by the
 * TskNotificationEventHandler and served via GET /v1/auth/notifications.
 *
 * Platform-level notifications (userId = null) are visible to all authenticated users
 * (or filtered by role — consuming app can override this).
 */
public class AuthNotification {

    @dev.tsk.auth.core.id.GeneratedId(prefix = "NT", letters = dev.tsk.auth.core.id.IdCase.UPPER)
    private String              id;
    private String              eventId;    // Kafka eventId for idempotency dedup
    private String              userId;     // null = platform-level notification
    private String              eventType;  // AuthEventPublisher.EventType name
    private String              message;    // human-readable display text
    private Map<String, Object> metadata;   // event-specific details (JSON)
    private String              severity;   // EventSeverity name (ZERO/LOW/MEDIUM/CRITICAL); null on rows from before severities
    private boolean             read;
    private Instant             createdAt;

    public AuthNotification() {}

    public String getId()                        { return id; }
    public void   setId(String v)               { this.id = v; }

    public String getEventId()                   { return eventId; }
    public void   setEventId(String v)          { this.eventId = v; }

    public String getUserId()                    { return userId; }
    public void   setUserId(String v)           { this.userId = v; }

    public String getEventType()                 { return eventType; }
    public void   setEventType(String v)        { this.eventType = v; }

    public String getMessage()                   { return message; }
    public void   setMessage(String v)          { this.message = v; }

    public Map<String, Object> getMetadata()    { return metadata; }
    public void setMetadata(Map<String, Object> v) { this.metadata = v; }

    public String getSeverity()                  { return severity; }
    public void   setSeverity(String v)         { this.severity = v; }

    public boolean isRead()                      { return read; }
    public void    setRead(boolean v)           { this.read = v; }

    public Instant getCreatedAt()                { return createdAt; }
    public void    setCreatedAt(Instant v)      { this.createdAt = v; }
}
