package dev.tsk.payments.spi;

import dev.tsk.payments.model.Money;
import dev.tsk.payments.model.PaymentFlow;
import dev.tsk.payments.model.PaymentMethod;

import java.time.Instant;
import java.util.Set;

/**
 * What a provider opens at the gateway: exactly {@code amount}, for these methods, closing at {@code expiresAt}.
 * {@code paymentId} goes to the gateway as the receipt or reference, so the order can be traced back.
 */
public record ProviderOrderRequest(String paymentId, String buyerId, Money amount, String description, PaymentFlow flow,
                                   Set<PaymentMethod> methods, Instant expiresAt, String successUrl, String failureUrl) {
}
