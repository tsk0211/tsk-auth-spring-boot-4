package dev.tsk.auth.subscription;

import dev.tsk.auth.core.model.PlanVersion;
import dev.tsk.auth.core.model.SubscriptionInfo;
import dev.tsk.auth.core.model.SubscriptionPlan;
import dev.tsk.auth.core.model.SubscriptionRecord;
import dev.tsk.auth.core.port.PlanCatalog;
import dev.tsk.auth.core.port.SubscriptionPort;
import dev.tsk.auth.core.port.SubscriptionStore;
import dev.tsk.auth.subscription.enforce.EnforcementMode;
import dev.tsk.auth.subscription.enforce.EnforcementModeSource;
import dev.tsk.auth.subscription.enforce.EnforcementPolicy;
import dev.tsk.auth.subscription.enforce.PlanChangePolicy;
import dev.tsk.auth.subscription.entitle.PlanLimits;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Clock;
import java.util.Optional;
import java.util.OptionalInt;

/**
 * The {@link SubscriptionPort}: reads the user's stored subscription (none means the free plan), applies the
 * {@link EnforcementPolicy} in the current mode, and checks limits against the plan version the user is on. Limits refuse only in {@code ENFORCE}; in {@code WARN} they are logged. Never throws: when the store
 * cannot be read, the user is let in and the error is logged.
 */
public class TskSubscriptionService implements SubscriptionPort, PlanLimits {

    private static final Logger log = LoggerFactory.getLogger(TskSubscriptionService.class);

    private final SubscriptionStore subscriptions;
    private final PlanCatalog plans;
    private final EnforcementPolicy policy;
    private final EnforcementModeSource modes;
    private final PlanChangePolicy planChange;
    private final Clock clock;

    public TskSubscriptionService(SubscriptionStore subscriptions, PlanCatalog plans, EnforcementPolicy policy,
                                  EnforcementModeSource modes, PlanChangePolicy planChange, Clock clock) {
        this.subscriptions = subscriptions;
        this.plans = plans;
        this.policy = policy;
        this.modes = modes;
        this.planChange = planChange == null ? PlanChangePolicy.KEEP_VERSION : planChange;
        this.clock = clock;
    }

    @Override
    public SubscriptionInfo getForUser(String userId) {
        try {
            SubscriptionRecord rec = subscriptions.find(userId).orElse(null);
            SubscriptionInfo info = policy.evaluate(userId, rec, modes.current(), clock.instant());
            if (info.getWarning() != null && modes.current() == EnforcementMode.WARN) {
                log.warn("[tsk-auth/subscription] User {} would be refused in enforce mode: {}", userId, info.getWarning());
            }
            return info;
        } catch (RuntimeException e) {
            log.error("[tsk-auth/subscription] Could not read the subscription of {}; letting them in: {}", userId, e.toString());
            SubscriptionInfo open = new SubscriptionInfo(userId, null, SubscriptionInfo.Status.NONE, null);
            open.setEnforced(false);
            return open;
        }
    }

    @Override
    public boolean canCreateSession(String userId, int currentSessionCount) {
        SubscriptionInfo sub = getForUser(userId);
        Optional<SubscriptionPlan> limits = limitsFor(sub);
        boolean reached = limits.map(p -> p.isSessionLimitReached(currentSessionCount)).orElse(false);
        if (!reached) return true;
        if (sub.isEnforced()) return false;
        if (modes.current() == EnforcementMode.WARN) {
            log.warn("[tsk-auth/subscription] User {} is over the session limit of plan {} ({} sessions)", userId,
                    sub.getPlanId(), currentSessionCount);
        }
        return true;
    }

    @Override
    public OptionalInt maxApiKeys(String userId) {
        SubscriptionInfo sub = getForUser(userId);
        if (!sub.isEnforced()) return OptionalInt.empty();
        return limitsFor(sub).map(p -> OptionalInt.of(p.getMaxApiKeys())).orElseGet(OptionalInt::empty);
    }

    /** The limits of the plan version the user is on, as the plan change policy decides. */
    @Override
    public Optional<SubscriptionPlan> limitsFor(SubscriptionInfo sub) {
        if (sub == null || sub.getPlanId() == null) return Optional.empty();
        try {
            Optional<PlanVersion> v = sub.getPlanVersion() <= 0 || planChange != PlanChangePolicy.KEEP_VERSION
                    && planChange != PlanChangePolicy.ON_RENEWAL
                    ? plans.current(sub.getPlanId())
                    : plans.version(sub.getPlanId(), sub.getPlanVersion());
            return v.map(PlanVersion::limits);
        } catch (RuntimeException e) {
            log.error("[tsk-auth/subscription] Could not read plan {}: {}", sub.getPlanId(), e.toString());
            return Optional.empty();
        }
    }
}
