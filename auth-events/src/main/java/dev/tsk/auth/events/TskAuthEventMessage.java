package dev.tsk.auth.events;

import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;

/**
 * The wire format of every tsk-auth event, whichever broker carries it (Kafka, Redis Streams, Redis Pub/Sub,
 * RabbitMQ or your own {@link TskEventSender}). Sent as JSON; consumers read it back with any Jackson ObjectMapper
 * that knows java.time types.
 *
 * Key: {@link #keyOf} — the user id, so one user's events stay in order where the broker partitions by key.
 */
public record TskAuthEventMessage(
        String              eventId,        // unique per event — consumers use it to drop duplicates
        String              eventType,      // AuthEventPublisher.EventType name
        String              aggregateId,    // userId or entityId (the affected subject)
        String              aggregateType,  // "User" | "Session" | "ApiKey" | "Subscription" | "Role"
        Instant             timestamp,
        String              source,         // "tsk-auth:<application name>"
        String              version,        // "1.0" — schema version for forward compatibility
        Map<String, Object> metadata        // provider, ipAddress, deviceInfo, success, and the event's own metadata
) {

    /** The schema version this library writes. */
    public static final String SCHEMA_VERSION = "1.0";

    /** Builds the message for an auth event. */
    public static TskAuthEventMessage from(AuthEvent event, String source, String eventId) {
        Map<String, Object> meta = new HashMap<>();
        if (event.provider()   != null) meta.put("provider",   event.provider());
        if (event.ipAddress()  != null) meta.put("ipAddress",  event.ipAddress());
        if (event.deviceInfo() != null) meta.put("deviceInfo", event.deviceInfo());
        meta.put("success", event.success());
        if (event.metadata()   != null) meta.putAll(event.metadata());

        return new TskAuthEventMessage(
                eventId,
                event.type().name(),
                event.userId(),
                aggregateTypeOf(event.type().name()),
                event.timestamp(),
                source,
                SCHEMA_VERSION,
                meta);
    }

    /** The broker key: the subject's id, or the event id for platform events that have no subject. */
    public static String keyOf(TskAuthEventMessage message) {
        return message.aggregateId() != null ? message.aggregateId() : message.eventId();
    }

    static String aggregateTypeOf(String eventType) {
        if (eventType.startsWith("API_KEY"))      return "ApiKey";
        if (eventType.startsWith("SUBSCRIPTION")) return "Subscription";
        if (eventType.startsWith("ROLE_")
         || eventType.startsWith("PERMISSION_"))  return "Role";
        if (eventType.equals("SESSION_REVOKED"))  return "Session";
        return "User";
    }
}
