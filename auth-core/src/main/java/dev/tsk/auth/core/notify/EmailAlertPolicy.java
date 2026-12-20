package dev.tsk.auth.core.notify;

import dev.tsk.auth.core.model.EventSeverity;
import dev.tsk.auth.core.port.NotificationPreferenceStore;

/**
 * Decides whether an event of a given severity should be <b>emailed</b> to a user.
 *
 * <ul>
 *   <li>{@link EventSeverity#CRITICAL} — always. No preference can switch this off.</li>
 *   <li>{@link EventSeverity#ZERO} — never.</li>
 *   <li>{@code LOW} / {@code MEDIUM} — when the severity is at or above the user's chosen threshold, or the
 *       global default ({@code tsk.auth.notifications.default-email-level}, MEDIUM) if they never chose one.</li>
 * </ul>
 *
 * This only makes the decision. Sending the email is the job of whichever module delivers it, which asks
 * here first — so the rule lives in one place however many channels there end up being.
 */
public class EmailAlertPolicy {

    private final NotificationPreferenceStore preferences;
    private final EventSeverity defaultThreshold;

    /** @param defaultThreshold the threshold for users with no stored preference; must be LOW, MEDIUM or CRITICAL */
    public EmailAlertPolicy(NotificationPreferenceStore preferences, EventSeverity defaultThreshold) {
        if (defaultThreshold == null || !defaultThreshold.isSelectableThreshold()) {
            throw new IllegalArgumentException("default email level must be LOW, MEDIUM or CRITICAL, got " + defaultThreshold);
        }
        this.preferences = preferences;
        this.defaultThreshold = defaultThreshold;
    }

    public boolean shouldEmail(String userId, EventSeverity severity) {
        if (severity == null || severity == EventSeverity.ZERO) return false;
        if (severity == EventSeverity.CRITICAL) return true;
        return severity.atLeast(thresholdFor(userId));
    }

    /** The user's effective threshold (their choice, or the global default). */
    public EventSeverity thresholdFor(String userId) {
        if (userId == null || preferences == null) return defaultThreshold;
        return preferences.findByUserId(userId)
                .map(p -> p.getEmailMinSeverity())
                .filter(s -> s != null && s.isSelectableThreshold())
                .orElse(defaultThreshold);
    }

    public EventSeverity defaultThreshold() {
        return defaultThreshold;
    }
}
