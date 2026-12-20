package dev.tsk.auth.notifications.config;

import dev.tsk.auth.core.model.EventSeverity;
import dev.tsk.auth.core.notify.EventSeverityPolicy;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.core.env.Environment;

import java.util.EnumMap;
import java.util.Locale;
import java.util.Map;

/**
 * Reads the {@code tsk.auth.notifications.*} severity settings from the Environment, failing startup with a
 * message that names the bad value rather than ignoring it:
 *
 * <pre>
 * tsk.auth.notifications:
 *   include-level-zero: false      # show routine events (login success, token refresh, API-key use) in the list
 *   default-email-level: MEDIUM    # LOW | MEDIUM | CRITICAL — email threshold for users who never chose one
 *   severity:                      # per-event override of the shipped rating (ZERO | LOW | MEDIUM | CRITICAL)
 *     PIN_CHANGED: LOW
 * </pre>
 *
 * CRITICAL events are always emailed whatever the default level is — see EmailAlertPolicy.
 */
public final class NotificationSettings {

    static final String PREFIX = "tsk.auth.notifications";

    private NotificationSettings() {}

    public static boolean includeLevelZero(Environment env) {
        return env.getProperty(PREFIX + ".include-level-zero", Boolean.class, false);
    }

    public static EventSeverity defaultEmailLevel(Environment env) {
        String raw = env.getProperty(PREFIX + ".default-email-level", "MEDIUM");
        EventSeverity level = parseLevel(PREFIX + ".default-email-level", raw);
        if (!level.isSelectableThreshold()) {
            throw new IllegalStateException("[tsk-auth] " + PREFIX + ".default-email-level must be LOW, MEDIUM or CRITICAL "
                    + "(ZERO events are never emailed), got '" + raw + "'.");
        }
        return level;
    }

    public static EventSeverityPolicy severityPolicy(Environment env) {
        Map<String, String> raw = Binder.get(env)
                .bind(PREFIX + ".severity", Bindable.mapOf(String.class, String.class)).orElse(Map.of());
        Map<EventType, EventSeverity> overrides = new EnumMap<>(EventType.class);
        raw.forEach((key, value) -> {
            String name = key.trim().toUpperCase(Locale.ROOT).replace('-', '_');
            EventType type;
            try {
                type = EventType.valueOf(name);
            } catch (IllegalArgumentException e) {
                throw new IllegalStateException("[tsk-auth] " + PREFIX + ".severity." + key + ": no such event type.");
            }
            overrides.put(type, parseLevel(PREFIX + ".severity." + key, value));
        });
        return new EventSeverityPolicy(overrides);
    }

    private static EventSeverity parseLevel(String property, String raw) {
        try {
            return EventSeverity.valueOf(raw.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException | NullPointerException e) {
            throw new IllegalStateException("[tsk-auth] " + property + "='" + raw + "' is not a severity "
                    + "(use ZERO, LOW, MEDIUM or CRITICAL).");
        }
    }
}
