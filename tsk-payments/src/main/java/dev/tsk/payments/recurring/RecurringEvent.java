package dev.tsk.payments.recurring;

import java.time.Instant;

/**
 * A recurring-billing webhook, read after its signature was checked. {@code ACTIVATED}: the first payment went through
 * ({@code userId} and {@code planCode} come from the metadata the application sent). {@code RENEWED}: a period was paid
 * ({@code periodEnd} is the new end). {@code PAYMENT_FAILED}: a charge failed. {@code CANCELLED}: the subscription ended.
 * {@code signedAt} is the time covered by the signature, when the gateway signs one (checked against
 * {@code tsk.payments.webhook.tolerance}).
 */
public record RecurringEvent(String eventId, Type type, String subscriptionId, String userId, String planCode,
                             Instant periodEnd, Instant occurredAt, Instant signedAt, String detail) {

    public enum Type { ACTIVATED, RENEWED, PAYMENT_FAILED, CANCELLED, IGNORED }

    public static RecurringEvent ignored(String eventId, String detail) {
        return new RecurringEvent(eventId, Type.IGNORED, null, null, null, null, null, null, detail);
    }
}
