package dev.tsk.auth.core.model;

/**
 * How much an auth event matters to the person it happened to. Ordered: {@code ZERO < LOW < MEDIUM < CRITICAL}.
 *
 * <ul>
 *   <li>{@link #ZERO} — routine traffic (a login succeeded, a token refreshed, an API key was used). Not shown
 *       in the notification list unless {@code tsk.auth.notifications.include-level-zero=true}, and never emailed.</li>
 *   <li>{@link #LOW} — worth seeing in the app, not worth an email by default (a session was revoked, the
 *       profile changed).</li>
 *   <li>{@link #MEDIUM} — a security-relevant change the owner should know about (password set, a new API key,
 *       MFA turned on).</li>
 *   <li>{@link #CRITICAL} — account-takeover territory (password changed or reset, MFA removed, refresh-token
 *       theft detected, account suspended). <b>Always emailed; a user's preference cannot turn it off.</b></li>
 * </ul>
 */
public enum EventSeverity {
    ZERO, LOW, MEDIUM, CRITICAL;

    public boolean atLeast(EventSeverity other) {
        return compareTo(other) >= 0;
    }

    /** Levels a user may choose as their email threshold. ZERO is not offered: zero-level events are never emailed. */
    public boolean isSelectableThreshold() {
        return this != ZERO;
    }
}
