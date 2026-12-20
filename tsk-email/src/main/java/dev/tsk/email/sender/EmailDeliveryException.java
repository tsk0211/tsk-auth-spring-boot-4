package dev.tsk.email.sender;

/**
 * Thrown when a transport fails. The message holds only the provider name and an exception class or
 * status, never the recipient, a link, a code or a provider response body, because these messages end
 * up in logs.
 *
 * <p>{@link #permanent()} is true when trying again cannot help, for example when the receiving server
 * rejected every recipient. The outbox stops retrying such a message at once.
 */
public class EmailDeliveryException extends RuntimeException {

    private final boolean permanent;

    public EmailDeliveryException(String provider, String reason) {
        this(provider, reason, false);
    }

    public EmailDeliveryException(String provider, String reason, boolean permanent) {
        super("Email delivery failed via " + provider + ": " + reason);
        this.permanent = permanent;
    }

    public boolean permanent() {
        return permanent;
    }
}
