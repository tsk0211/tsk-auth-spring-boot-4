package dev.tsk.auth.subscription.entitle;

import dev.tsk.auth.core.model.SubscriptionPlan;

import java.util.Optional;

/**
 * What a user's plan grants: its features and its usage quotas. A user whose subscription has run out gets the free
 * plan's. Replace the bean to decide entitlements another way.
 */
public interface Entitlements {

    /** The plan version that applies to the user now; empty only when even the free plan cannot be read. */
    Optional<SubscriptionPlan> plan(String userId);

    /** Whether the user's plan includes {@code feature}. */
    boolean has(String userId, String feature);

    /**
     * Whether the user may use {@code feature} now: {@link #has} in enforce mode; always {@code true} in warn mode (it is
     * logged) and in off mode.
     */
    boolean permits(String userId, String feature);

    /** The user's limit for usage {@code key} per period; 0 means unlimited. */
    long quota(String userId, String key);
}
