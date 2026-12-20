package dev.tsk.auth.core.model;

import java.time.Instant;

/**
 * One user's notification settings. Today a single choice: the lowest severity worth an <i>email</i>
 * ("email me at this level or above"). In-app notifications are unaffected — the user can always open the
 * app and see everything the severity policy admits — and {@link EventSeverity#CRITICAL} is emailed
 * regardless of this value.
 *
 * Stored separately from the user record on purpose: apps own their user table/collection, and a new
 * column on it would break them.
 */
public class NotificationPreference {

    private String userId;
    private EventSeverity emailMinSeverity;
    private Instant updatedAt;

    public NotificationPreference() {}

    public NotificationPreference(String userId, EventSeverity emailMinSeverity, Instant updatedAt) {
        this.userId = userId;
        this.emailMinSeverity = emailMinSeverity;
        this.updatedAt = updatedAt;
    }

    public String getUserId() { return userId; }
    public void setUserId(String userId) { this.userId = userId; }

    public EventSeverity getEmailMinSeverity() { return emailMinSeverity; }
    public void setEmailMinSeverity(EventSeverity emailMinSeverity) { this.emailMinSeverity = emailMinSeverity; }

    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
