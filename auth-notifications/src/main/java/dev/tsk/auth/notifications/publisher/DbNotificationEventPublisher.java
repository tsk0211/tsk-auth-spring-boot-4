package dev.tsk.auth.notifications.publisher;

import dev.tsk.auth.core.model.AuthNotification;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.NotificationPort;
import dev.tsk.auth.core.port.SessionStore;
import dev.tsk.auth.notifications.support.NotificationFilter;
import dev.tsk.auth.notifications.support.NotificationMessageBuilder;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Executor;

/**
 * Writes auth events directly to NotificationPort — no Kafka broker, topic, or
 * broker message schema involved. Activated by tsk.auth.notifications.enabled=true
 * when no other AuthEventPublisher (e.g. Kafka) has already claimed the slot.
 *
 * Unlike TskNotificationEventHandler (broker path), there's no message-redelivery to dedupe against here,
 * so eventId is just a fresh UUID per publish() call — it only needs to satisfy the
 * unique-column constraint, not correlate across retries.
 *
 * The actual store() call runs on a dedicated background executor rather than the calling
 * thread: a JPA/Mongo write is a real blocking DB round trip, unlike Kafka's async producer
 * send, and every event-emitting auth request (login, MFA, role changes...) would otherwise
 * take that latency hit inline.
 */
public class DbNotificationEventPublisher implements AuthEventPublisher {

    /** Shared id assigner; Spring replaces the default with the configured bean. */
    private dev.tsk.auth.core.id.IdAssigner ids = dev.tsk.auth.core.id.IdAssigner.withDefaults();

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setIds(dev.tsk.auth.core.id.IdAssigner ids) { this.ids = ids; }


    private static final Logger log = LoggerFactory.getLogger(DbNotificationEventPublisher.class);

    private final NotificationPort notificationPort;
    private final SessionStore     sessionStore;
    private final Executor         executor;
    private final NotificationFilter filter;

    public DbNotificationEventPublisher(NotificationPort notificationPort,
                                        SessionStore sessionStore,
                                        Executor executor) {
        this(notificationPort, sessionStore, executor, NotificationFilter.admitAll());
    }

    public DbNotificationEventPublisher(NotificationPort notificationPort,
                                        SessionStore sessionStore,
                                        Executor executor,
                                        NotificationFilter filter) {
        this.notificationPort = notificationPort;
        this.sessionStore     = sessionStore;
        this.executor         = executor;
        this.filter           = filter;
    }

    @Override
    public void publish(AuthEvent event) {
        executor.execute(() -> storeSafely(event));
    }

    private void storeSafely(AuthEvent event) {
        try {
            Map<String, String> enrichedMetadata = buildEnrichedMetadata(event);
            String message = NotificationMessageBuilder.buildMessage(event.type(), enrichedMetadata);
            if (message == null) return; // event type not handled — skip, same as the Kafka path
            java.util.Optional<dev.tsk.auth.core.model.EventSeverity> severity = filter.admit(event.type());
            if (severity.isEmpty()) return; // zero-severity (routine) event and level zero is off

            AuthNotification notification = new AuthNotification();
            ids.assign(notification);
            notification.setEventId(ids.generator().generate(dev.tsk.auth.core.id.IdSpecs.EVENT));
            notification.setUserId(event.userId());
            notification.setEventType(event.type().name());
            notification.setMessage(message);
            notification.setSeverity(severity.get().name());
            notification.setMetadata(new HashMap<>(enrichedMetadata));
            notification.setCreatedAt(event.timestamp());

            notificationPort.store(notification);

            if (event.type() == EventType.USER_SUSPENDED && event.userId() != null) {
                log.info("[tsk-auth/notifications] Revoking all sessions for suspended user {}", event.userId());
                sessionStore.revokeAllByUserId(event.userId());
            }
        } catch (Exception e) {
            // Never let a notification-storage failure break the calling auth flow —
            // same fire-and-forget contract KafkaAuthEventPublisher already honors.
            log.warn("[tsk-auth/notifications] Failed to store notification for event {}: {}",
                    event.type(), e.getMessage());
        }
    }

    // AuthEvent carries provider/ipAddress/deviceInfo as dedicated fields, not inside
    // metadata() — but NotificationMessageBuilder (and the message text) only reads the
    // metadata map. TskAuthEventMessage.from() does this same promotion for the Kafka path;
    // mirrored here so both transports produce identical notification text for the same event.
    private Map<String, String> buildEnrichedMetadata(AuthEvent event) {
        Map<String, String> merged = new HashMap<>();
        if (event.metadata() != null) merged.putAll(event.metadata());
        if (event.ipAddress()  != null) merged.putIfAbsent("ipAddress", event.ipAddress());
        if (event.deviceInfo() != null) merged.putIfAbsent("deviceInfo", event.deviceInfo());
        return merged;
    }
}
