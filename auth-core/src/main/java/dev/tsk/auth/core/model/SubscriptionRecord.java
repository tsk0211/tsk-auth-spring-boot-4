package dev.tsk.auth.core.model;

import java.time.Instant;

/**
 * A user's stored subscription. {@code rowVersion} is for optimistic locking: a store only saves a change made from the
 * row it read. {@code lastEventAt} is the time of the newest change applied, so an older webhook that arrives late is
 * ignored. {@code periodEnd} {@code null} means no end date. {@code pendingPlanCode} is a plan change booked for the end of
 * the period; {@code paymentRetryAt} is when the user was asked to pay again after a renewal did not go through;
 * {@code trialUsed} says the user's one free trial is spent.
 */
public record SubscriptionRecord(String userId, String planCode, int planVersion, SubscriptionInfo.Status status,
                                 Instant periodStart, Instant periodEnd, Instant graceUntil, boolean cancelAtPeriodEnd,
                                 String provider, String providerRef, Instant lastEventAt, long rowVersion, Instant updatedAt,
                                 String pendingPlanCode, Instant paymentRetryAt, boolean trialUsed) {

    public SubscriptionRecord {
        if (userId == null || userId.isBlank()) throw new IllegalArgumentException("userId is required");
        if (status == null) throw new IllegalArgumentException("status is required");
    }

    /** Whether a payment provider renews this subscription by itself. */
    public boolean providerManaged() {
        return provider != null && providerRef != null && !providerRef.isBlank();
    }
}
