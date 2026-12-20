package dev.tsk.auth.autoconfigure.properties;

/**
 * Gated by the auth-notifications module (dev.tsk.auth.notifications.config.NotificationsAutoConfiguration).
 * When enabled and no AuthEventPublisher is already registered (e.g. Kafka), auth events are
 * written directly to the NotificationPort (JPA or Mongo, whichever adapter is on the classpath)
 * on a small background executor — no Kafka broker required.
 */
public class NotificationsSettings {
    /** Default false — enables the direct-DB (Kafka-free) event/notification publisher. */
    private boolean enabled = false;

    public boolean isEnabled()           { return enabled; }
    public void    setEnabled(boolean v) { this.enabled = v; }
}
