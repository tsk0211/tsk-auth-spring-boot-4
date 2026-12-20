package dev.tsk.payments.spi;

import java.time.Instant;

/**
 * A gateway event, read from a webhook whose signature the provider has checked with its own secret. {@code eventId} makes
 * it idempotent. {@code providerOrderId} is the gateway order (or QR, or session) it is about; the payment is found by it
 * and by the provider that received it, never by anything else in the body. {@code amountMinor} and {@code currency} are
 * what the gateway says was paid or refunded. {@code signedAt} is the time covered by the signature, when the gateway signs
 * one (it is checked against {@code tsk.payments.webhook.tolerance}); {@code occurredAt} is when the event happened.
 */
public record PaymentEvent(String eventId, PaymentEventType type, String providerOrderId, String providerPaymentId,
                           String currency, long amountMinor, boolean fullRefund, Instant occurredAt, Instant signedAt,
                           String detail) {

    public static PaymentEvent ignored(String eventId, String detail) {
        return new PaymentEvent(eventId, PaymentEventType.IGNORED, null, null, null, 0, false, null, null, detail);
    }
}
