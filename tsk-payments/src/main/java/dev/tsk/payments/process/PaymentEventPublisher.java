package dev.tsk.payments.process;

import dev.tsk.payments.model.Payment;

/**
 * Tells the application what happened to a payment: runs every matching {@link dev.tsk.payments.api.TskPaymentListener},
 * then publishes a {@link dev.tsk.payments.api.PaymentLifecycleEvent}. {@link #paid} throws when a listener fails, so the
 * grant is retried; the others log and carry on.
 */
public interface PaymentEventPublisher {

    void paid(Payment payment);

    void revoked(Payment payment);

    void closed(Payment payment);

    void refundDue(Payment payment);
}
