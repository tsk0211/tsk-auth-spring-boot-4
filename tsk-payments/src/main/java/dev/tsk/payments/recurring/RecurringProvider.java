package dev.tsk.payments.recurring;

import dev.tsk.payments.spi.WebhookRequest;

/**
 * A gateway's own recurring billing (Stripe Subscriptions, Razorpay Subscriptions): the gateway charges every period,
 * retries failed cards and handles mandates; the application only learns the outcome from its webhooks. tsk-payments-stripe
 * and tsk-payments-razorpay register one each; register your own bean to add another gateway.
 */
public interface RecurringProvider {

    /** The same short name as the gateway's {@code PaymentProvider}, e.g. {@code stripe}. */
    String id();

    /** Creates the recurring price (Stripe) or plan (Razorpay) at the gateway and returns its id. */
    String createPlan(RecurringPlan plan);

    /** Opens the gateway's hosted page where the buyer sets up the subscription. Nothing is granted until its webhook. */
    RecurringCheckout start(RecurringStart start);

    /** Moves the subscription to another gateway plan, now or from the next period. */
    void changePlan(String subscriptionId, String providerPlanId, boolean atPeriodEnd);

    /** Cancels the subscription, now or at the end of the paid period. Safe on one already cancelled. */
    void cancel(String subscriptionId, boolean atPeriodEnd);

    /** Asks the gateway, server to server, where the subscription stands (for webhooks that never came). */
    RecurringState fetch(String subscriptionId);

    /**
     * Checks the webhook's signature with this gateway's webhook secret and reads it. Throws
     * {@link dev.tsk.payments.spi.WebhookSignatureException} when it is not genuine.
     */
    RecurringEvent parseWebhook(WebhookRequest request);
}
