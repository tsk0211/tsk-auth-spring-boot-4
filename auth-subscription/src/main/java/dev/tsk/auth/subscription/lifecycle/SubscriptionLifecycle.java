package dev.tsk.auth.subscription.lifecycle;

import dev.tsk.auth.core.model.SubscriptionRecord;
import dev.tsk.auth.subscription.renewal.BillingGateway;

/**
 * What a signed-in user does with their own subscription. Throws {@link java.util.NoSuchElementException} for an unknown
 * plan, {@link IllegalArgumentException} for a bad request and {@link IllegalStateException} when the step is not possible
 * now (the message is a short code such as {@code trial_used}).
 */
public interface SubscriptionLifecycle {

    /** Opens the gateway's page where the user subscribes to {@code planCode}; the plan starts when the gateway confirms. */
    BillingGateway.Checkout checkout(String userId, String planCode, String currency, String provider);

    /** Starts the plan's free trial; each user gets one trial. */
    SubscriptionRecord startTrial(String userId, String planCode);

    /** Moves a paying user to another plan, now or at the end of the period. Moving to the free plan is a cancel. */
    SubscriptionRecord changePlan(String userId, String planCode, PlanChangeTiming timing);

    /** Cancels the paid plan, now or at the end of the period; the user goes back to the free plan. */
    SubscriptionRecord cancel(String userId, boolean atPeriodEnd);
}
