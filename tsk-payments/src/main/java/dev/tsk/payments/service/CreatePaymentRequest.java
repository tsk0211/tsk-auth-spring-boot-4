package dev.tsk.payments.service;

import dev.tsk.payments.model.PaymentFlow;
import dev.tsk.payments.model.PaymentMethod;

/**
 * What the buyer wants to pay for. It names the item, never an amount: the price comes from your
 * {@link dev.tsk.payments.api.TskPayableResolver}. {@code method} narrows the offer to one method (all allowed when
 * {@code null}); {@code currency} defaults to {@code tsk.payments.default-currency}; {@code quantity} defaults to 1.
 */
public record CreatePaymentRequest(String itemType, String itemId, Integer quantity, String currency, PaymentMethod method,
                                   PaymentFlow flow) {
}
