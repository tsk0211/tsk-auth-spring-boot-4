package dev.tsk.auth.subscription.renewal;

import dev.tsk.auth.core.model.PlanPrice;
import dev.tsk.auth.core.model.PlanVersion;

import java.time.Instant;
import java.util.Map;
import java.util.Optional;

/**
 * The payment gateways that renew subscriptions by themselves (Stripe, Razorpay), seen from the subscription module.
 * The default, over tsk-payments' recurring providers, loads when tsk-payments is on the classpath and its subscription
 * bridge is on; without one, plans are only assigned by admins or bought once.
 */
public interface BillingGateway {

    /** Creates the price at every gateway and returns the gateway ids by gateway name. Recurring prices only. */
    Map<String, String> register(PlanVersion version, PlanPrice price);

    /** Opens the gateway's page where the user sets up the subscription; nothing is granted until its webhook. */
    Checkout start(String provider, String userId, String planCode, String providerPlanId, String successUrl, String cancelUrl);

    void changePlan(String provider, String subscriptionRef, String providerPlanId, boolean atPeriodEnd);

    void cancel(String provider, String subscriptionRef, boolean atPeriodEnd);

    /** The end of the paid period, when the gateway says the subscription is paid up; empty otherwise. */
    Optional<Instant> paidUntil(String provider, String subscriptionRef);

    /** The gateway names, in preference order. */
    java.util.List<String> providers();

    record Checkout(String provider, String reference, String url) { }
}
