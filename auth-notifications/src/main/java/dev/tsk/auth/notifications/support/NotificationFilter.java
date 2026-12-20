package dev.tsk.auth.notifications.support;

import dev.tsk.auth.core.model.EventSeverity;
import dev.tsk.auth.core.notify.EventSeverityPolicy;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;

import java.util.Optional;

/**
 * Decides which events become stored (in-app) notifications, and with which severity — shared by the Kafka
 * listener and the direct-DB publisher so the two transports can never disagree.
 *
 * An event is admitted unless its severity is {@link EventSeverity#ZERO} and
 * {@code tsk.auth.notifications.include-level-zero} is off (the default). ZERO is routine traffic — a login
 * succeeded, a token refreshed — which would otherwise fill every user's list with noise.
 */
public class NotificationFilter {

    private final EventSeverityPolicy policy;
    private final boolean includeLevelZero;

    public NotificationFilter(EventSeverityPolicy policy, boolean includeLevelZero) {
        this.policy = policy;
        this.includeLevelZero = includeLevelZero;
    }

    /** Admits everything that has a message, rating it with the shipped severities. Used when no filter is configured. */
    public static NotificationFilter admitAll() {
        return new NotificationFilter(new EventSeverityPolicy(), true);
    }

    /** The event's severity if it should be stored, empty if it should be dropped. */
    public Optional<EventSeverity> admit(EventType type) {
        EventSeverity severity = policy.severityOf(type);
        if (severity == EventSeverity.ZERO && !includeLevelZero) return Optional.empty();
        return Optional.of(severity);
    }
}
