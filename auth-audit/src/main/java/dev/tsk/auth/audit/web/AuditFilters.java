package dev.tsk.auth.audit.web;

import dev.tsk.auth.core.port.AuditEventStore;
import dev.tsk.auth.core.port.AuditEventStore.AuditQuery;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;

import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/** Turns the audit endpoints' request parameters into a checked {@link AuditQuery}, and back into a map for the trail. */
final class AuditFilters {

    private static final Set<String> OUTCOMES = Set.of("SUCCESS", "DENIED", "FAILED");

    private AuditFilters() {}

    /** A filter the caller got wrong; the message is safe to show. */
    static final class BadFilter extends RuntimeException {
        BadFilter(String message) { super(message, null, false, false); }
    }

    static AuditQuery query(String type, String userId, String actor, String involving, String action, String subjectType,
                                    String subjectId, String scope, String outcome, String from, String to, int page, int size) {
        Instant fromInstant = instant(from, "from");
        Instant toInstant = instant(to, "to");
        String eventType = blankToNull(type);
        if (eventType != null) {
            eventType = eventType.toUpperCase(Locale.ROOT);
            if (!eventType.equals(AuditEventStore.ACTION_TYPE)) {
                try {
                    EventType.valueOf(eventType);
                } catch (IllegalArgumentException e) {
                    throw new BadFilter("Unknown event type: " + type + " (use ACTION for application actions)");
                }
            }
        }
        String result = blankToNull(outcome);
        if (result != null) {
            result = result.toUpperCase(Locale.ROOT);
            if (!OUTCOMES.contains(result)) throw new BadFilter("outcome must be SUCCESS, DENIED or FAILED");
        }
        int safeSize = size <= 0 ? 50 : Math.min(size, TskAuditController.MAX_PAGE_SIZE);
        return new AuditQuery(eventType, blankToNull(userId), blankToNull(actor), blankToNull(involving), blankToNull(subjectType),
                blankToNull(subjectId), blankToNull(scope), blankToNull(action), result, fromInstant, toInstant, Math.max(0, page), safeSize);
    }

    private static Instant instant(String value, String name) {
        if (value == null || value.isBlank()) return null;
        try {
            return Instant.parse(value.trim());
        } catch (DateTimeParseException e) {
            throw new BadFilter(name + " must be an ISO-8601 instant, for example 2026-10-07T00:00:00Z");
        }
    }

    static Map<String, String> filters(AuditQuery q) {
        Map<String, String> m = new LinkedHashMap<>();
        put(m, "type", q.type());
        put(m, "userId", q.userId());
        put(m, "actor", q.actorId());
        put(m, "involving", q.involving());
        put(m, "action", q.action());
        put(m, "subjectType", q.subjectType());
        put(m, "subjectId", q.subjectId());
        put(m, "scope", q.scopeId());
        put(m, "outcome", q.outcome());
        put(m, "from", q.from() == null ? null : q.from().toString());
        put(m, "to", q.to() == null ? null : q.to().toString());
        return m;
    }

    private static void put(Map<String, String> m, String key, String value) {
        if (value != null) m.put(key, value);
    }

    private static String blankToNull(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }
}
