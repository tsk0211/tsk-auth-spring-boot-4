package dev.tsk.auth.subscription.support;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.core.id.TskIdGenerator;
import dev.tsk.auth.core.model.PlanStatus;
import dev.tsk.auth.subscription.enforce.PlanChangePolicy;
import dev.tsk.auth.subscription.plan.TskPlanCatalog;
import dev.tsk.auth.subscription.store.JdbcPlanStore;
import dev.tsk.auth.subscription.store.JdbcSubscriptionStore;
import dev.tsk.auth.subscription.update.TskSubscriptionUpdater;

import java.time.Duration;
import java.time.Instant;

/** Real JDBC stores on H2 with plans "free" (v1, 2 sessions), "basic" (v1), "pro" (v1, v2) and an archived "legacy". */
public final class StoreFixture {

    public static final Instant NOW = Instant.parse("2026-12-19T00:00:00Z");

    public final SubscriptionDb db = new SubscriptionDb();
    public final JdbcPlanStore plans = new JdbcPlanStore(db.jdbc, db.tx, new ObjectMapper());
    public final JdbcSubscriptionStore subscriptions = new JdbcSubscriptionStore(db.jdbc);
    public final FixedClock clock = new FixedClock(NOW);
    public final TskPlanCatalog catalog = new TskPlanCatalog(plans, Duration.ZERO, clock);
    public final RecordingAudit audit = new RecordingAudit();

    public StoreFixture() {
        plans.create(Plans.plan("free", PlanStatus.ACTIVE, 1), Plans.free("free", 1, 2));
        plans.create(Plans.plan("basic", PlanStatus.ACTIVE, 1), Plans.version("basic", 1, 1));
        plans.create(Plans.plan("pro", PlanStatus.ACTIVE, 1), Plans.version("pro", 1, 3));
        plans.addVersion(Plans.version("pro", 2, 10), 1);
        plans.create(Plans.plan("legacy", PlanStatus.ACTIVE, 1), Plans.version("legacy", 1, 1));
        plans.setStatus("legacy", PlanStatus.ARCHIVED);
    }

    /** Adds an active plan with a trial and a recurring price known to the gateways (stripe, razorpay). */
    public void addGatewayPlan(String code, int trialDays, int maxSessions) {
        dev.tsk.auth.core.model.SubscriptionPlan limits = Plans.limits(code, maxSessions, 1);
        limits.setTrialDays(trialDays);
        plans.create(Plans.plan(code, PlanStatus.ACTIVE, 1), new dev.tsk.auth.core.model.PlanVersion(code, 1, limits, java.util.List.of(
                new dev.tsk.auth.core.model.PlanPrice("INR", 99_900, dev.tsk.auth.core.model.BillingInterval.MONTH, 1,
                        java.util.Map.of("stripe", "price_" + code, "razorpay", "plan_" + code)),
                new dev.tsk.auth.core.model.PlanPrice("USD", 1_999, dev.tsk.auth.core.model.BillingInterval.MONTH, 1,
                        java.util.Map.of("stripe", "price_" + code + "_usd"))), "admin", T0()));
        catalog.refresh();
    }

    private static Instant T0() {
        return Plans.T0;
    }

    public TskSubscriptionUpdater updater(PlanChangePolicy policy) {
        return new TskSubscriptionUpdater(subscriptions, catalog, policy, audit, new TskIdGenerator(), clock);
    }
}
