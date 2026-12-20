package dev.tsk.auth.adapter.mongo.entity;

import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.index.Indexed;
import org.springframework.data.mongodb.core.mapping.Document;
import org.springframework.data.mongodb.core.mapping.Field;

import java.time.Instant;
import java.util.Map;

@Document(collection = "auth_notifications")
public class MongoAuthNotification {

    @Id
    private String id;

    @Indexed(unique = true)
    private String eventId;

    @Indexed
    private String userId;    // null = platform-level notification

    private String eventType;
    private String message;

    // Native nested document — no JSON-text serialization needed, unlike the JPA store.
    private Map<String, Object> metadata;

    private String severity;   // EventSeverity name; absent on documents from before severities existed

    @Field("read")
    private boolean read = false;

    private Instant createdAt;

    public String getId()                          { return id; }
    public void   setId(String v)                  { this.id = v; }

    public String getEventId()                     { return eventId; }
    public void   setEventId(String v)             { this.eventId = v; }

    public String getUserId()                      { return userId; }
    public void   setUserId(String v)              { this.userId = v; }

    public String getEventType()                   { return eventType; }
    public void   setEventType(String v)           { this.eventType = v; }

    public String getMessage()                     { return message; }
    public void   setMessage(String v)              { this.message = v; }

    public Map<String, Object> getMetadata()        { return metadata; }
    public void setMetadata(Map<String, Object> v)  { this.metadata = v; }

    public String getSeverity()                     { return severity; }
    public void   setSeverity(String v)             { this.severity = v; }

    public boolean isRead()                         { return read; }
    public void    setRead(boolean v)               { this.read = v; }

    public Instant getCreatedAt()                   { return createdAt; }
    public void    setCreatedAt(Instant v)          { this.createdAt = v; }
}
