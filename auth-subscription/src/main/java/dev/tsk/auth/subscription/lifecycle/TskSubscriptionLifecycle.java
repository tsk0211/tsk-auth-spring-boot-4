package dev.tsk.auth.subscription.lifecycle;

import dev.tsk.auth.core.model.PlanPrice;
import dev.tsk.auth.core.model.PlanRecord;
import dev.tsk.auth.core.model.PlanStatus;
import dev.tsk.auth.core.model.PlanVersion;
import dev.tsk.auth.core.model.SubscriptionChange;
import dev.tsk.auth.core.model.SubscriptionInfo.Status;
import dev.tsk.auth.core.model.SubscriptionRecord;
import dev.tsk.auth.core.port.PlanCatalog;
import dev.tsk.auth.core.port.SubscriptionUpdatePort;
import dev.tsk.auth.subscription.notify.SubscriptionNotifier;
import dev.tsk.auth.subscription.renewal.BillingGateway;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.NoSuchElementException;
import java.util.Optional;

/**
 * Default {@link SubscriptionLifecycle}. A gateway-managed subscription is changed or cancelled at the gateway first, then
 * here; a change booked for the end of the period is applied when the renewal arrives. A subscription the gateway does not
 * manage (assigned by an admin, or bought once) changes plan at once.
 */
public class TskSubscriptionLifecycle implements SubscriptionLifecycle {

    static final String SOURCE = "user";

    private final SubscriptionUpdatePort updates;
    private final PlanCatalog catalog;
    private final BillingGateway billing;
    private final SubscriptionNotifier notifier;
    private final String freePlan;
    private final String successUrl;
    private final String cancelUrl;
    private final Clock clock;

    public TskSubscriptionLifecycle(SubscriptionUpdatePort updates, PlanCatalog catalog, BillingGateway billing,
                                    SubscriptionNotifier notifier, String freePlan, String successUrl, String cancelUrl, Clock clock) {
        this.updates = updates;
        this.catalog = catalog;
        this.billing = billing;
        this.notifier = notifier;
        this.freePlan = freePlan;
        this.successUrl = successUrl;
        this.cancelUrl = cancelUrl;
        this.clock = clock;
    }

    @Override
    public BillingGateway.Checkout checkout(String userId, String planCode, String currency, String provider) {
        if (billing == null) throw new IllegalStateException("billing_off");
        PlanVersion v = forSale(planCode);
        if (v.isFree()) throw new IllegalArgumentException("plan is free");
        SubscriptionRecord rec = updates.current(userId).orElse(null);
        if (rec != null && rec.providerManaged() && running(rec)) throw new IllegalStateException("already_subscribed");
        String gateway = provider != null && !provider.isBlank() ? provider : billing.providers().stream().findFirst().orElse(null);
        PlanPrice price = v.prices().stream()
                .filter(p -> currency == null || currency.isBlank() || p.isIn(currency))
                .filter(p -> p.providerPlanId(gateway) != null).findFirst()
                .orElseThrow(() -> new IllegalStateException("plan_not_at_gateway"));
        return billing.start(gateway, userId, v.code(), price.providerPlanId(gateway), successUrl, cancelUrl);
    }

    @Override
    public SubscriptionRecord startTrial(String userId, String planCode) {
        PlanVersion v = forSale(planCode);
        int days = v.limits().getTrialDays();
        if (days <= 0) throw new IllegalStateException("plan_has_no_trial");
        SubscriptionRecord rec = updates.current(userId).orElse(null);
        if (rec != null && rec.trialUsed()) throw new IllegalStateException("trial_used");
        if (rec != null && !freePlan.equals(rec.planCode()) && running(rec)) throw new IllegalStateException("already_subscribed");
        SubscriptionRecord after = updates.apply(SubscriptionChange.forUser(userId).plan(v.code()).status(Status.TRIAL)
                .periodEnd(clock.instant().plus(Duration.ofDays(days))).trialUsed(true).noProvider().noPendingPlan()
                .noPaymentRetry().cancelAtPeriodEnd(false).source(SOURCE).actor(userId).reason("trial").build());
        notifier.started(userId, v.code(), true);
        return after;
    }

    @Override
    public SubscriptionRecord changePlan(String userId, String planCode, PlanChangeTiming timing) {
        if (freePlan.equals(planCode)) return cancel(userId, timing != PlanChangeTiming.NOW);
        PlanVersion target = forSale(planCode);
        SubscriptionRecord rec = updates.current(userId).orElse(null);
        if (rec == null || freePlan.equals(rec.planCode()) || rec.status() == Status.TRIAL) {
            throw new IllegalStateException("checkout_required");
        }
        if (planCode.equals(rec.planCode())) return rec;
        if (!rec.providerManaged()) return apply(userId, SubscriptionChange.forUser(userId).plan(planCode).noPendingPlan(), "plan_change");
        boolean atEnd = timing == PlanChangeTiming.PERIOD_END;
        billing().changePlan(rec.provider(), rec.providerRef(), gatewayPlan(target, rec), atEnd);
        return atEnd
                ? apply(userId, SubscriptionChange.forUser(userId).pendingPlan(planCode), "plan_change_at_period_end")
                : apply(userId, SubscriptionChange.forUser(userId).plan(planCode).noPendingPlan(), "plan_change");
    }

    @Override
    public SubscriptionRecord cancel(String userId, boolean atPeriodEnd) {
        SubscriptionRecord rec = updates.current(userId).orElse(null);
        if (rec == null || freePlan.equals(rec.planCode())) throw new IllegalStateException("nothing_to_cancel");
        Instant now = clock.instant();
        boolean laterEnd = atPeriodEnd && rec.periodEnd() != null && rec.periodEnd().isAfter(now);
        if (rec.providerManaged()) billing().cancel(rec.provider(), rec.providerRef(), laterEnd);
        if (laterEnd) {
            return apply(userId, SubscriptionChange.forUser(userId).cancelAtPeriodEnd(true).noPendingPlan(), "cancel_at_period_end");
        }
        SubscriptionRecord after = updates.apply(Changes.toFree(userId, freePlan, SOURCE, userId, "cancelled"));
        notifier.cancelled(userId, rec.planCode());
        return after;
    }

    private SubscriptionRecord apply(String userId, SubscriptionChange.Builder change, String reason) {
        return updates.apply(change.source(SOURCE).actor(userId).reason(reason).build());
    }

    /** The plan's current version, if it is open to new subscribers. */
    private PlanVersion forSale(String planCode) {
        PlanRecord plan = catalog.plan(planCode).orElseThrow(() -> new NoSuchElementException("unknown_plan"));
        if (plan.status() != PlanStatus.ACTIVE) throw new IllegalStateException("plan_not_open");
        return catalog.current(planCode).orElseThrow(() -> new NoSuchElementException("unknown_plan"));
    }

    /** The target plan's gateway id, in the same currency as the plan the user is on when it has one there. */
    private String gatewayPlan(PlanVersion target, SubscriptionRecord rec) {
        Optional<String> currency = catalog.version(rec.planCode(), rec.planVersion()).stream()
                .flatMap(v -> v.prices().stream()).filter(p -> p.providerPlanId(rec.provider()) != null).map(PlanPrice::currency).findFirst();
        return target.prices().stream()
                .filter(p -> currency.isEmpty() || p.isIn(currency.get()))
                .map(p -> p.providerPlanId(rec.provider())).filter(id -> id != null).findFirst()
                .orElseThrow(() -> new IllegalStateException("plan_not_at_gateway"));
    }

    private BillingGateway billing() {
        if (billing == null) throw new IllegalStateException("billing_off");
        return billing;
    }

    private static boolean running(SubscriptionRecord rec) {
        return rec.status() == Status.ACTIVE || rec.status() == Status.TRIAL || rec.status() == Status.PAST_DUE;
    }
}
