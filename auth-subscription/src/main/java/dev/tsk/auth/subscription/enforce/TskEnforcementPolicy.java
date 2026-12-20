package dev.tsk.auth.subscription.enforce;

import dev.tsk.auth.core.model.SubscriptionInfo;
import dev.tsk.auth.core.model.SubscriptionInfo.Status;
import dev.tsk.auth.core.model.SubscriptionRecord;

import java.time.Duration;
import java.time.Instant;

/**
 * Default {@link EnforcementPolicy}. A paid period that has ended becomes {@code PAST_DUE} for the grace period (login
 * still works), then {@code EXPIRED}; one cancelled at period end becomes {@code CANCELLED} with no grace. A user with no
 * subscription is on the free plan (there is no "no plan" state). In {@code OFF} and {@code WARN} modes nothing is refused
 * ({@code enforced = false}); {@code WARN} also names the problem in {@code warning}.
 */
public class TskEnforcementPolicy implements EnforcementPolicy {

    private final Duration grace;
    private final String freePlan;

    public TskEnforcementPolicy(Duration grace, String freePlan) {
        this.grace = grace == null || grace.isNegative() ? Duration.ZERO : grace;
        if (freePlan == null || freePlan.isBlank()) throw new IllegalStateException("tsk.auth.subscription.free-plan is required");
        this.freePlan = freePlan;
    }

    @Override
    public SubscriptionInfo evaluate(String userId, SubscriptionRecord rec, EnforcementMode mode, Instant now) {
        SubscriptionInfo info = rec == null ? noSubscription(userId) : fromRecord(userId, rec, now);
        EnforcementMode m = mode == null ? EnforcementMode.OFF : mode;
        info.setEnforced(m == EnforcementMode.ENFORCE);
        if (m == EnforcementMode.OFF) {
            info.setWarning(null);
        } else if (info.getWarning() == null && !allowedWhenEnforced(info)) {
            info.setWarning(info.getStatus().name());
        }
        return info;
    }

    private SubscriptionInfo noSubscription(String userId) {
        return new SubscriptionInfo(userId, freePlan, Status.ACTIVE, null);
    }

    private SubscriptionInfo fromRecord(String userId, SubscriptionRecord rec, Instant now) {
        Status status = rec.status();
        Instant end = rec.periodEnd();
        Instant graceUntil = null;
        String warning = null;
        boolean running = status == Status.ACTIVE || status == Status.TRIAL || status == Status.PAST_DUE;
        if (running && end != null && !now.isBefore(end)) {
            if (rec.cancelAtPeriodEnd()) {
                status = Status.CANCELLED;
            } else {
                Instant until = rec.graceUntil() != null ? rec.graceUntil() : end.plus(grace);
                if (now.isBefore(until)) {
                    status = Status.PAST_DUE;
                    graceUntil = until;
                    warning = Status.PAST_DUE.name();
                } else {
                    status = Status.EXPIRED;
                }
            }
        }
        SubscriptionInfo info = new SubscriptionInfo(userId, rec.planCode(), status, end);
        info.setPlanVersion(rec.planVersion());
        info.setGraceUntil(graceUntil);
        info.setWarning(warning);
        return info;
    }

    private static boolean allowedWhenEnforced(SubscriptionInfo info) {
        Status s = info.getStatus();
        return s == null || s == Status.NONE || s == Status.ACTIVE || s == Status.TRIAL || s == Status.PAST_DUE;
    }
}
