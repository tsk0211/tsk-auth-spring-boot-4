package dev.tsk.auth.subscription.entitle;

import dev.tsk.auth.core.model.SubscriptionInfo;
import dev.tsk.auth.core.model.SubscriptionPlan;

import java.util.Optional;

/** The limits and features of the plan version a subscription is on, as the plan change policy decides. */
public interface PlanLimits {

    Optional<SubscriptionPlan> limitsFor(SubscriptionInfo subscription);
}
