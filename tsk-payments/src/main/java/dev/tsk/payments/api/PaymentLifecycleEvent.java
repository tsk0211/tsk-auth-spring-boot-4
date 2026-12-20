package dev.tsk.payments.api;

import dev.tsk.payments.model.Payment;

/**
 * Published as a Spring application event whenever a payment is paid, revoked, closed or flagged for refund, for code that
 * prefers {@code @EventListener} to a {@link TskPaymentListener}. It is published after the listeners have run.
 */
public record PaymentLifecycleEvent(Type type, Payment payment) {

    public enum Type { PAID, REVOKED, CLOSED, REFUND_DUE }
}
