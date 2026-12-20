package dev.tsk.payments.api;

import dev.tsk.payments.model.Payment;

/**
 * Your application implements this to grant what was bought, and to take it back on a refund or chargeback. Called only
 * after the payment is verified (signature, amount, currency and a gateway re-check). {@link #onPaid} runs until it
 * succeeds once for a payment, so it must be safe to call again if an earlier call failed half way.
 */
public interface TskPaymentListener {

    /** Whether this listener handles items of {@code itemType}. */
    boolean supports(String itemType);

    /** Grant the item. */
    void onPaid(Payment payment);

    /** Take the item back: the payment was refunded in full, or the buyer raised a chargeback. */
    default void onRevoked(Payment payment) { }

    /** The payment expired or was cancelled unpaid. */
    default void onClosed(Payment payment) { }

    /** Money arrived that was not accepted (after expiry, or a wrong amount) and waits for a refund. Nothing was granted. */
    default void onRefundDue(Payment payment) { }
}
