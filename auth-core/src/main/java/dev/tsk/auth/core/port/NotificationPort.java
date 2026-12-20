package dev.tsk.auth.core.port;

import dev.tsk.auth.core.model.AuthNotification;

import java.util.List;

/**
 * Port for notification storage and retrieval.
 * Default implementation: JpaNotificationStore (in auth-notifications module).
 *
 * Consuming apps can override to store notifications in a different backend
 * (MongoDB, DynamoDB, etc.) or to add push notification delivery.
 */
public interface NotificationPort {

    /**
     * Store a new notification. Idempotent: if a notification with the same eventId
     * already exists, the call is silently ignored (prevents Kafka re-delivery duplicates).
     */
    void store(AuthNotification notification);

    /**
     * Returns paginated notifications for a user, newest first.
     * @param readFilter null = all, true = read only, false = unread only
     */
    List<AuthNotification> getUserNotifications(String userId, Boolean readFilter,
                                                int limit, int offset);

    /**
     * Returns platform-level notifications (userId = null), newest first.
     * These are visible to all authenticated users (announcements, maintenance notices, etc.).
     */
    List<AuthNotification> getPlatformNotifications(int limit, int offset);

    /** Mark one notification as read. Validates userId ownership. Returns false if not found/not owned. */
    boolean markAsRead(String notificationId, String userId);

    /** Mark all unread notifications for a user as read. Returns count updated. */
    int markAllAsRead(String userId);

    /** Count unread notifications for a user (fast — used for badge count in UI). */
    long countUnread(String userId);
}
