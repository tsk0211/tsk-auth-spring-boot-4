package dev.tsk.payments.service;

import dev.tsk.payments.model.PaymentFlow;
import dev.tsk.payments.model.PaymentMethod;
import dev.tsk.payments.spi.PaymentProvider;

import java.util.List;
import java.util.Optional;

/**
 * Picks the gateway for a new payment. Routing only decides where an order is opened: once opened, the provider is fixed on
 * the payment and only that provider's signed webhook can settle it. Replace the bean for your own rules.
 */
public interface PaymentProviderRouter {

    /**
     * Gateways to try, in order. The first is used; the rest only with failover, and only when the first refused to open an
     * order. Throws {@link java.util.NoSuchElementException} when none fits.
     */
    List<PaymentProvider> route(String currency, PaymentMethod method, PaymentFlow flow);

    /** An enabled provider by id: the only way a webhook finds its provider. */
    Optional<PaymentProvider> provider(String id);

    List<String> enabledIds();
}
