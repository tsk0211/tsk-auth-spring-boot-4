package dev.tsk.auth.subscription.lifecycle;

import dev.tsk.auth.core.model.SubscriptionChange;
import dev.tsk.auth.core.model.SubscriptionInfo.Status;

/** Changes several parts of the module make the same way. */
public final class Changes {

    private Changes() {
    }

    /** Back to the free plan, with no end date, no gateway subscription and nothing pending. */
    public static SubscriptionChange toFree(String userId, String freePlan, String source, String actor, String reason) {
        return SubscriptionChange.forUser(userId).plan(freePlan).status(Status.ACTIVE).noPeriodEnd().noProvider().noPendingPlan()
                .noPaymentRetry().cancelAtPeriodEnd(false).source(source).actor(actor).reason(reason).build();
    }
}
