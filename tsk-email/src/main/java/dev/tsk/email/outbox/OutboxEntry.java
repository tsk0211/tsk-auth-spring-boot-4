package dev.tsk.email.outbox;

import java.time.Instant;

/**
 * One stored message and its delivery state, as a store keeps it.
 *
 * <p>{@code payload} is the serialised {@link dev.tsk.email.message.EmailMessage} (see {@link EmailMessageCodec}).
 * It holds links and codes, so it is cleared once the message is sent and never appears in {@link #toString()}.
 * {@code lastError} and {@code bounceReason} hold only safe text: a provider name and an exception class or status.
 */
public record OutboxEntry(
        String id,
        OutboxStatus status,
        String payload,
        String type,
        String subject,
        String maskedRecipient,
        int attempts,
        Instant nextAttemptAt,
        Instant leaseUntil,
        String lastError,
        BounceType bounceType,
        String bounceReason,
        Instant createdAt,
        Instant updatedAt) {

    public static final int MAX_ERROR_LENGTH = 200;

    /** A new entry, due at once. */
    public static OutboxEntry pending(String id, String payload, String type, String subject, String maskedRecipient, Instant now) {
        return new OutboxEntry(id, OutboxStatus.PENDING, payload, type, subject, maskedRecipient, 0, now, null,
                null, null, null, now, now);
    }

    /** Cuts text to what every store can hold. */
    public static String clip(String s) {
        if (s == null) return null;
        return s.length() <= MAX_ERROR_LENGTH ? s : s.substring(0, MAX_ERROR_LENGTH);
    }

    @Override
    public String toString() {
        return "OutboxEntry[" + id + ", " + status + ", attempts=" + attempts + ", to=" + maskedRecipient
                + ", subject=" + subject + (lastError == null ? "" : ", lastError=" + lastError) + "]";
    }
}
