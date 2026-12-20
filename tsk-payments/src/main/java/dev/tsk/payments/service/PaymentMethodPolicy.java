package dev.tsk.payments.service;

import dev.tsk.payments.model.Payable;
import dev.tsk.payments.model.PaymentFlow;
import dev.tsk.payments.model.PaymentMethod;
import dev.tsk.payments.spi.PaymentProvider;

import java.util.Set;

/** Which methods and flows a payment may use. Replace the bean to allow or block methods per item or buyer. */
public interface PaymentMethodPolicy {

    /** Throws {@link IllegalArgumentException} when {@code flow} is not allowed. */
    void checkFlow(PaymentFlow flow, PaymentProvider provider);

    /**
     * The methods to offer: what the application allows, what was asked for (all when empty) and what the provider takes.
     * Throws {@link IllegalArgumentException} when nothing is left.
     */
    Set<PaymentMethod> methodsFor(Payable payable, Set<PaymentMethod> requested, PaymentProvider provider);
}
