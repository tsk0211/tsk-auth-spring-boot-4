package dev.tsk.payments.service;

import dev.tsk.payments.model.Payment;

import java.util.List;
import java.util.Optional;

/**
 * Starting, reading and cancelling payments for a signed-in buyer. Throws {@link java.util.NoSuchElementException} for an
 * unknown item or provider, {@link IllegalArgumentException} for a bad request, {@link IllegalStateException} when payments
 * are switched off or the buyer has too many open payments, and {@link dev.tsk.payments.spi.PaymentProviderException} when
 * the gateway fails.
 */
public interface PaymentService {

    PaymentCreated createPayment(String buyerId, CreatePaymentRequest request);

    /** The payment, only if it belongs to {@code buyerId}. */
    Optional<Payment> getStatus(String paymentId, String buyerId);

    /** Closes an open payment of the buyer at the gateway, then marks it cancelled. Empty when it isn't theirs. */
    Optional<Payment> cancel(String paymentId, String buyerId);

    List<Payment> history(String buyerId, int limit);
}
