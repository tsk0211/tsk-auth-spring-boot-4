package dev.tsk.payments.spi;

import dev.tsk.payments.model.PaymentFlow;
import dev.tsk.payments.model.PaymentMethod;
import dev.tsk.payments.model.PaymentMode;

import java.util.Set;

/**
 * One payment gateway. tsk-payments-razorpay and tsk-payments-stripe each register one when their {@code enabled} property
 * is true; register your own bean to add another gateway (Cashfree, PhonePe, Paytm). Several can be on at once. Keys and
 * secrets come from properties or the environment and are never logged or returned.
 */
public interface PaymentProvider {

    /** Short, stable name used in properties, the webhook URL and stored payments, e.g. {@code razorpay}. */
    String id();

    /** Methods this provider takes, as configured. */
    Set<PaymentMethod> supportedMethods();

    boolean supports(PaymentFlow flow);

    /** Currencies it takes; empty means any. */
    default Set<String> currencies() {
        return Set.of();
    }

    /** Fails at startup when the configured keys are not for {@code mode} (a live key in test mode, or the reverse). */
    void checkMode(PaymentMode mode);

    /** Opens an order, checkout session or QR code at the gateway for exactly {@code request.amount()}. */
    ProviderOrder createOrder(ProviderOrderRequest request);

    /** Closes the order or QR at the gateway so it can no longer be paid. Must be safe to call on a closed or paid order. */
    void cancelOrder(String providerOrderId, PaymentFlow flow);

    /** Asks the gateway, server to server, whether the order is paid and for how much. */
    ProviderOrderStatus fetchOrder(String providerOrderId, PaymentFlow flow);

    /**
     * Checks the webhook's signature with this provider's own webhook secret and reads it. Throws
     * {@link WebhookSignatureException} when it is not genuine. Nothing in the body is trusted before the check.
     */
    PaymentEvent parseWebhook(WebhookRequest request);
}
