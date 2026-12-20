package dev.tsk.payments.port;

/**
 * Makes the id of a new payment. The id is sent to the gateway as the order's receipt and shown to the buyer, so it
 * must be unique and hard to guess, but it is not a secret. Define your own bean to use your app's id scheme.
 */
@FunctionalInterface
public interface PaymentIdGenerator {

    String newPaymentId();
}
