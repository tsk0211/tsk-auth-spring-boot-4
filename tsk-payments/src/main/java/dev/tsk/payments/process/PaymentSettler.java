package dev.tsk.payments.process;

import dev.tsk.payments.model.Payment;

import java.time.Instant;

/**
 * Applies a verified outcome to a payment. Every change is conditional on the payment's current status, so the webhook and
 * the expiry job can't both win. Called only with verified facts: from {@link dev.tsk.payments.verify.PaymentVerifier} or
 * from a server-to-server gateway check.
 */
public interface PaymentSettler {

    /**
     * Money arrived. Open and within its expiry: PAID, then the item is granted. Closed, expired, or a different amount:
     * REFUND_DUE and nothing is granted. Already PAID but not granted: the grant is retried.
     */
    void paid(Payment payment, String providerPaymentId, boolean amountMatches, Instant paidAt);

    /** The gateway refunded the payment, fully or in part. */
    void refunded(Payment payment, boolean full);

    /** The buyer raised a chargeback. */
    void disputed(Payment payment);

    /** The order closed unpaid (expired at the gateway, or by the expiry job). */
    void expired(Payment payment, String reason);

    /** One attempt failed; the order stays open for another try. */
    void attemptFailed(Payment payment, String reason);

    /** Retries the grant of a paid payment whose listeners failed earlier. */
    void grant(Payment payment);
}
