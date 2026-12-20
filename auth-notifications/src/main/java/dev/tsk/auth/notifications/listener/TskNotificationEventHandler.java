package dev.tsk.auth.notifications.listener;

import dev.tsk.auth.core.id.IdAssigner;
import dev.tsk.auth.core.model.AuthNotification;
import dev.tsk.auth.core.model.EventSeverity;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.core.port.NotificationPort;
import dev.tsk.auth.core.port.SessionStore;
import dev.tsk.auth.events.TskAuthEventHandler;
import dev.tsk.auth.events.TskAuthEventMessage;
import dev.tsk.auth.notifications.support.NotificationFilter;
import dev.tsk.auth.notifications.support.NotificationMessageBuilder;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

/**
 * Stores auth events that arrive from a broker (Kafka, Redis Streams, Redis Pub/Sub or RabbitMQ) as user-facing
 * notifications. The broker modules' listeners deliver every event here through the shared
 * {@link dev.tsk.auth.events.TskAuthEventDispatcher}, so notifications work the same over each broker.
 *
 * For each event:
 *   1. Builds a human-readable notification message
 *   2. Stores it via NotificationPort (idempotent on eventId)
 *   3. For USER_SUSPENDED: also revokes all active sessions immediately
 *
 * Extending: subclass and override {@link #handle} (call {@code super.handle(event)} to keep the default notification),
 * or register another {@link TskAuthEventHandler} bean beside this one.
 */
public class TskNotificationEventHandler implements TskAuthEventHandler {

    private static final Logger log = LoggerFactory.getLogger(TskNotificationEventHandler.class);

    private final NotificationPort   notificationPort;
    private final SessionStore       sessionStore;
    private final NotificationFilter filter;

    /** Shared id assigner; Spring replaces the default with the configured bean. */
    private IdAssigner ids = IdAssigner.withDefaults();

    public TskNotificationEventHandler(NotificationPort notificationPort, SessionStore sessionStore,
                                       NotificationFilter filter) {
        this.notificationPort = notificationPort;
        this.sessionStore     = sessionStore;
        this.filter           = filter;
    }

    @Autowired(required = false)
    public void setIds(IdAssigner ids) {
        this.ids = ids;
    }

    /**
     * Storage and session revocation run in one transaction: if revoking fails, the notification insert is rolled back
     * too, so the broker's retry runs both again.
     */
    @Override
    @Transactional
    public void handle(TskAuthEventMessage event) {
        EventType type = typeOf(event);
        if (type == null) return;  // event type this version doesn't know (older or newer producer) — skip
        String message = NotificationMessageBuilder.buildMessage(type, stringMetadata(event));
        if (message == null) return;  // event type not stored as a notification
        Optional<EventSeverity> severity = filter.admit(type);
        if (severity.isEmpty()) return;  // zero-severity (routine) event and level zero is off

        AuthNotification notification = new AuthNotification();
        ids.assign(notification);
        notification.setEventId(event.eventId());
        notification.setUserId(event.aggregateId());  // null for platform events
        notification.setEventType(event.eventType());
        notification.setMessage(message);
        notification.setSeverity(severity.get().name());
        notification.setMetadata(buildMetadata(event));
        notification.setCreatedAt(event.timestamp() != null ? event.timestamp() : Instant.now());

        notificationPort.store(notification);

        if (type == EventType.USER_SUSPENDED && event.aggregateId() != null) {
            log.info("[tsk-auth/notifications] Revoking all sessions for suspended user {}", event.aggregateId());
            sessionStore.revokeAllByUserId(event.aggregateId());
        }
    }

    private static EventType typeOf(TskAuthEventMessage event) {
        if (event.eventType() == null) return null;
        try {
            return EventType.valueOf(event.eventType());
        } catch (IllegalArgumentException unknownType) {
            return null;
        }
    }

    private static Map<String, Object> buildMetadata(TskAuthEventMessage event) {
        Map<String, Object> meta = new HashMap<>();
        if (event.metadata() != null) meta.putAll(event.metadata());
        meta.put("eventType", event.eventType());
        meta.put("source",    event.source());
        meta.put("version",   event.version());
        return meta;
    }

    // NotificationMessageBuilder expects Map<String,String> (AuthEvent.metadata()'s type); the message's metadata is
    // Map<String,Object> — keep only the String entries.
    private static Map<String, String> stringMetadata(TskAuthEventMessage event) {
        if (event.metadata() == null) return Map.of();
        Map<String, String> result = new HashMap<>();
        event.metadata().forEach((k, v) -> { if (v instanceof String s) result.put(k, s); });
        return result;
    }
}
