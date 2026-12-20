package dev.tsk.auth.audit;

import dev.tsk.auth.core.audit.AuditCaller;
import dev.tsk.auth.core.audit.AuditDetail;
import dev.tsk.auth.core.notify.EventSeverityPolicy;
import dev.tsk.auth.core.port.AuditEventStore.AuditEntry;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;

import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Turns an {@link AuthEvent} into an {@link AuditEntry}: who did it, to what, what happened. The event says what it knows; the
 * request says who is calling; what neither says is worked out by rule, so an event raised by older code still lands with an
 * actor and a subject.
 */
final class AuditEntries {

    /** Events that mean "refused", not "went wrong". */
    private static final Set<EventType> REFUSALS = Set.of(EventType.ACCESS_DENIED, EventType.ADMIN_ACTION_DENIED,
            EventType.RATE_LIMITED, EventType.SUBSCRIPTION_LIMIT_REACHED);

    private static final EventSeverityPolicy SEVERITIES = new EventSeverityPolicy();

    private AuditEntries() {}

    static AuditEntry from(AuthEvent event, AuditCaller caller, String id) {
        AuditDetail detail = event.detail();
        Map<String, String> metadata = event.metadata() == null ? Map.of() : event.metadata();

        String by = blankToNull(metadata.get("by"));
        String actorId;
        String actorType;
        if (detail != null && detail.actorId() != null) {
            actorId = detail.actorId();
            actorType = detail.actorType() != null ? detail.actorType() : "USER";
        } else if (by != null) {
            actorId = by;
            actorType = caller.actorId() != null && by.equals(caller.actorId()) ? caller.actorType() : "USER";
        } else if (caller.actorId() != null) {
            actorId = caller.actorId();
            actorType = caller.actorType();
        } else if (event.userId() != null) {
            actorId = event.userId();
            actorType = "USER";
        } else {
            actorId = null;
            actorType = "SYSTEM";
        }

        String subjectType = detail != null ? detail.subjectType() : null;
        String subjectId = detail != null ? detail.subjectId() : null;
        if (subjectId == null && event.userId() != null) {
            subjectType = subjectType != null ? subjectType : "user";
            subjectId = event.userId();
        }

        String action = detail != null && detail.action() != null ? detail.action()
                : event.type().name().toLowerCase(Locale.ROOT).replace('_', '.');

        String outcome = event.success() ? "SUCCESS" : REFUSALS.contains(event.type()) ? "DENIED" : "FAILED";

        return new AuditEntry(id, event.timestamp(), event.type().name(), SEVERITIES.severityOf(event.type()).name(),
                event.userId(), event.provider(),
                event.ipAddress() != null ? event.ipAddress() : caller.ipAddress(),
                event.deviceInfo() != null ? event.deviceInfo() : caller.userAgent(),
                event.success(), metadata, actorId, actorType, action, subjectType, subjectId,
                detail != null ? detail.scopeId() : null, outcome, caller.requestId(), caller.sessionId(),
                detail != null ? detail.changes() : null);
    }

    private static String blankToNull(String value) {
        return value == null || value.isBlank() ? null : value;
    }
}
