package dev.tsk.auth.subscription.enforce;

import dev.tsk.auth.core.model.SubscriptionInfo;
import dev.tsk.auth.core.model.SubscriptionRecord;

import java.time.Instant;

/** Turns a stored subscription (or none) into what login and the token see. Replace the bean to change the rules. */
public interface EnforcementPolicy {

    /** {@code rec} is {@code null} when the user has no subscription. */
    SubscriptionInfo evaluate(String userId, SubscriptionRecord rec, EnforcementMode mode, Instant now);
}
