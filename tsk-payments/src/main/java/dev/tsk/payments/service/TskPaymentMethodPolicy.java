package dev.tsk.payments.service;

import dev.tsk.payments.model.Payable;
import dev.tsk.payments.model.PaymentFlow;
import dev.tsk.payments.model.PaymentMethod;
import dev.tsk.payments.spi.PaymentProvider;

import java.util.EnumSet;
import java.util.Set;

/** Default {@link PaymentMethodPolicy}, from {@code tsk.payments.methods} and {@code tsk.payments.qr.enabled}. */
public class TskPaymentMethodPolicy implements PaymentMethodPolicy {

    private final Set<PaymentMethod> allowed;
    private final boolean qrEnabled;

    public TskPaymentMethodPolicy(Set<PaymentMethod> allowed, boolean qrEnabled) {
        this.allowed = allowed == null || allowed.isEmpty() ? EnumSet.noneOf(PaymentMethod.class) : EnumSet.copyOf(allowed);
        this.qrEnabled = qrEnabled;
    }

    @Override
    public void checkFlow(PaymentFlow flow, PaymentProvider provider) {
        if (flow == PaymentFlow.QR && !qrEnabled) throw new IllegalArgumentException("qr_disabled");
        if (!provider.supports(flow)) throw new IllegalArgumentException("flow_not_supported");
    }

    @Override
    public Set<PaymentMethod> methodsFor(Payable payable, Set<PaymentMethod> requested, PaymentProvider provider) {
        Set<PaymentMethod> m = requested == null || requested.isEmpty() ? EnumSet.allOf(PaymentMethod.class) : EnumSet.copyOf(requested);
        m.retainAll(allowed);
        m.retainAll(provider.supportedMethods());
        if (m.isEmpty()) throw new IllegalArgumentException("no_payment_method");
        return m;
    }
}
