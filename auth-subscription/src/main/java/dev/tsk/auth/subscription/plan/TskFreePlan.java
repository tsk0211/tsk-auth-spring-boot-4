package dev.tsk.auth.subscription.plan;

import dev.tsk.auth.core.model.PlanRecord;
import dev.tsk.auth.core.model.PlanStatus;
import dev.tsk.auth.core.model.PlanVersion;
import dev.tsk.auth.core.model.SubscriptionPlan;
import dev.tsk.auth.core.port.PlanCatalog;
import dev.tsk.auth.core.port.PlanStore;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.SmartInitializingSingleton;

import java.time.Clock;
import java.time.Instant;
import java.util.List;

/**
 * Makes sure the free plan exists: at start, when the plan store has no plan with the free-plan code, it creates one
 * (active, no price, no limits). Admins set its limits afterwards with a new version. Everyone without a paid plan is on
 * it, so there is never a user with no plan.
 */
public class TskFreePlan implements SmartInitializingSingleton {

    private static final Logger log = LoggerFactory.getLogger(TskFreePlan.class);

    private final PlanStore store;
    private final PlanCatalog catalog;
    private final String code;
    private final Clock clock;

    public TskFreePlan(PlanStore store, PlanCatalog catalog, String code, Clock clock) {
        this.store = store;
        this.catalog = catalog;
        this.code = code;
        this.clock = clock;
    }

    @Override
    public void afterSingletonsInstantiated() {
        try {
            if (store.find(code).isPresent()) return;
            Instant now = clock.instant();
            SubscriptionPlan limits = new SubscriptionPlan();
            limits.setId(code);
            limits.setName("Free");
            limits.setTier("FREE");
            limits.setFeatures(List.of());
            if (store.create(new PlanRecord(code, PlanStatus.ACTIVE, 1, now), new PlanVersion(code, 1, limits, List.of(), "system", now))) {
                catalog.refresh();
                log.info("[tsk-auth/subscription] Created the free plan '{}'; set its limits with a new version", code);
            }
        } catch (RuntimeException e) {
            log.warn("[tsk-auth/subscription] Could not make sure the free plan '{}' exists: {}", code, e.toString());
        }
    }
}
