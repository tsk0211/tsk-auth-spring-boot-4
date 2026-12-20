package dev.tsk.auth.core.notify;

import dev.tsk.auth.core.model.EventSeverity;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;

import java.util.EnumMap;
import java.util.Map;

/**
 * The severity of every event type — one table, in one place, so rating an event is a one-line change.
 *
 * {@link #DEFAULTS} are the shipped ratings. They can be overridden per event with
 * {@code tsk.auth.notifications.severity.<EVENT_NAME>=LOW|MEDIUM|CRITICAL|ZERO} (see
 * auth-notifications); an event type that appears in neither is {@link EventSeverity#ZERO}, i.e. it never
 * produces a notification. That is deliberately the safe default: a newly added event type is silent until
 * somebody decides how much it matters.
 */
public class EventSeverityPolicy {

    public static final Map<EventType, EventSeverity> DEFAULTS = defaults();

    private final Map<EventType, EventSeverity> table = new EnumMap<>(EventType.class);

    public EventSeverityPolicy() {
        this(Map.of());
    }

    /** @param overrides replaces the default rating of the given event types */
    public EventSeverityPolicy(Map<EventType, EventSeverity> overrides) {
        table.putAll(DEFAULTS);
        table.putAll(overrides);
    }

    public EventSeverity severityOf(EventType type) {
        return type == null ? EventSeverity.ZERO : table.getOrDefault(type, EventSeverity.ZERO);
    }

    private static Map<EventType, EventSeverity> defaults() {
        Map<EventType, EventSeverity> m = new EnumMap<>(EventType.class);
        // ZERO — routine traffic. Unlisted types are ZERO too; listed here only to document the intent.
        for (EventType t : new EventType[]{EventType.LOGIN_SUCCESS, EventType.LOGIN_FAILURE, EventType.LOGOUT,
                EventType.TOKEN_REFRESH, EventType.MFA_CHALLENGE_ISSUED, EventType.MFA_SUCCESS, EventType.MFA_FAILURE,
                EventType.VERIFICATION_FAILED, EventType.API_KEY_USED}) m.put(t, EventSeverity.ZERO);

        // LOW — visible in the app, not emailed by default.
        for (EventType t : new EventType[]{EventType.SESSION_REVOKED, EventType.PASSWORD_RESET_REQUESTED,
                EventType.EMAIL_VERIFIED, EventType.PROFILE_CHANGED, EventType.ROLE_DEFINED,
                EventType.API_KEY_REVOKED, EventType.OAUTH_CLIENT_DEACTIVATED, EventType.EMAIL_TEMPLATE_UPDATED,
                EventType.SUBSCRIPTION_STARTED, EventType.SUBSCRIPTION_COMPLETED, EventType.SUBSCRIPTION_RENEWED,
                EventType.SUBSCRIPTION_EXPIRED, EventType.SUBSCRIPTION_CANCELLED,
                EventType.SUBSCRIPTION_LIMIT_REACHED}) m.put(t, EventSeverity.LOW);

        // MEDIUM — a security-relevant change the owner should know about.
        for (EventType t : new EventType[]{EventType.ACCOUNT_LOCKED, EventType.NEW_DEVICE_LOGIN, EventType.OTHER_SESSIONS_REVOKED,
                EventType.PASSWORD_SET, EventType.PIN_SET, EventType.PIN_CHANGED, EventType.MFA_ENROLLED,
                EventType.BACKUP_CODES_REGENERATED, EventType.USER_RESTORED, EventType.USER_DEACTIVATED,
                EventType.ROLE_ASSIGNED, EventType.ROLE_REMOVED, EventType.POLICY_PUBLISHED, EventType.POLICY_DISABLED,
                EventType.API_KEY_CREATED, EventType.API_KEY_RATE_ANOMALY,
                EventType.OAUTH_CLIENT_CREATED, EventType.EMAIL_TEMPLATE_PUBLISHED, EventType.SUBSCRIPTION_PLAN_CHANGED,
                // Deliberately MEDIUM, not LOW: the account-created email is the one a stranger can trigger by typing
                // someone else's address, so it must be sent at the default level WITH the "how to stop these emails"
                // instructions / unsubscribe link (see docs/explanations/tsk-email.md).
                EventType.USER_CREATED}) m.put(t, EventSeverity.MEDIUM);

        // CRITICAL — account-takeover territory. Always emailed.
        for (EventType t : new EventType[]{EventType.REFRESH_TOKEN_REUSE_DETECTED, EventType.PASSWORD_CHANGED, EventType.EMAIL_CHANGED,
                EventType.PASSWORD_RESET_COMPLETE, EventType.MFA_REMOVED, EventType.USER_SUSPENDED,
                EventType.USER_DELETED, EventType.SIGNING_KEY_ROTATED,
                // Billing notices the user must act on, so they are never filtered out by a preference.
                EventType.SUBSCRIPTION_PAYMENT_FAILED, EventType.SUBSCRIPTION_REMOVED}) m.put(t, EventSeverity.CRITICAL);
        return m;
    }
}
