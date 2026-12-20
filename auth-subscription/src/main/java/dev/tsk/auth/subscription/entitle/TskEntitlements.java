package dev.tsk.auth.subscription.entitle;

import dev.tsk.auth.core.model.PlanVersion;
import dev.tsk.auth.core.model.SubscriptionInfo;
import dev.tsk.auth.core.model.SubscriptionInfo.Status;
import dev.tsk.auth.core.model.SubscriptionPlan;
import dev.tsk.auth.core.port.PlanCatalog;
import dev.tsk.auth.core.port.SubscriptionPort;
import dev.tsk.auth.subscription.enforce.EnforcementMode;
import dev.tsk.auth.subscription.enforce.EnforcementModeSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Optional;

/**
 * Default {@link Entitlements}: the plan version from {@link PlanLimits} while the subscription is running
 * ({@code ACTIVE}, {@code TRIAL} or {@code PAST_DUE}), else the free plan's current version.
 */
public class TskEntitlements implements Entitlements {

    private static final Logger log = LoggerFactory.getLogger(TskEntitlements.class);

    private final SubscriptionPort subscriptions;
    private final PlanLimits limits;
    private final PlanCatalog catalog;
    private final EnforcementModeSource modes;
    private final String freePlan;

    public TskEntitlements(SubscriptionPort subscriptions, PlanLimits limits, PlanCatalog catalog, EnforcementModeSource modes,
                           String freePlan) {
        this.subscriptions = subscriptions;
        this.limits = limits;
        this.catalog = catalog;
        this.modes = modes;
        this.freePlan = freePlan;
    }

    @Override
    public Optional<SubscriptionPlan> plan(String userId) {
        SubscriptionInfo info = subscriptions.getForUser(userId);
        if (running(info.getStatus())) {
            Optional<SubscriptionPlan> own = limits.limitsFor(info);
            if (own.isPresent()) return own;
        }
        try {
            return catalog.current(freePlan).map(PlanVersion::limits);
        } catch (RuntimeException e) {
            log.error("[tsk-auth/subscription] Could not read the free plan {}: {}", freePlan, e.toString());
            return Optional.empty();
        }
    }

    @Override
    public boolean has(String userId, String feature) {
        return plan(userId).map(p -> p.hasFeature(feature)).orElse(false);
    }

    @Override
    public boolean permits(String userId, String feature) {
        EnforcementMode mode = modes.current();
        if (mode == EnforcementMode.OFF || has(userId, feature)) return true;
        if (mode == EnforcementMode.WARN) {
            log.warn("[tsk-auth/subscription] User {} used feature {}, which their plan does not include", userId, feature);
            return true;
        }
        return false;
    }

    @Override
    public long quota(String userId, String key) {
        return plan(userId).map(p -> p.quota(key)).orElse(0L);
    }

    private static boolean running(Status s) {
        return s == Status.ACTIVE || s == Status.TRIAL || s == Status.PAST_DUE;
    }
}
