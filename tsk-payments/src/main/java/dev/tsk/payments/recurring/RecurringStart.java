package dev.tsk.payments.recurring;

/**
 * A buyer starting a subscription. {@code userId} and {@code planCode} travel to the gateway as metadata and come back,
 * signed, in its webhooks, so the subscription is tied to the right user and plan.
 */
public record RecurringStart(String userId, String planCode, String providerPlanId, String successUrl, String cancelUrl) {

    public RecurringStart {
        if (userId == null || userId.isBlank()) throw new IllegalArgumentException("userId is required");
        if (providerPlanId == null || providerPlanId.isBlank()) throw new IllegalArgumentException("providerPlanId is required");
    }
}
