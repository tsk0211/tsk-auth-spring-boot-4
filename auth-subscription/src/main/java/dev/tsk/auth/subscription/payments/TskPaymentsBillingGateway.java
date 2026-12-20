package dev.tsk.auth.subscription.payments;

import dev.tsk.auth.core.model.PlanPrice;
import dev.tsk.auth.core.model.PlanVersion;
import dev.tsk.auth.subscription.renewal.BillingGateway;
import dev.tsk.payments.recurring.RecurringCheckout;
import dev.tsk.payments.recurring.RecurringPlan;
import dev.tsk.payments.recurring.RecurringProvider;
import dev.tsk.payments.recurring.RecurringProviders;
import dev.tsk.payments.recurring.RecurringStart;

import java.time.Clock;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/** {@link BillingGateway} over tsk-payments' recurring providers (Stripe Subscriptions, Razorpay Subscriptions). */
public class TskPaymentsBillingGateway implements BillingGateway {

    private final RecurringProviders providers;
    private final Clock clock;

    public TskPaymentsBillingGateway(RecurringProviders providers, Clock clock) {
        this.providers = providers;
        this.clock = clock;
    }

    @Override
    public Map<String, String> register(PlanVersion version, PlanPrice price) {
        Map<String, String> ids = new LinkedHashMap<>();
        RecurringPlan plan = new RecurringPlan(version.code(), version.version(), version.limits().getName(), price.currency(),
                price.amountMinor(), price.interval().name(), price.intervalCount());
        for (RecurringProvider p : providers.all()) ids.put(p.id(), p.createPlan(plan));
        return ids;
    }

    @Override
    public Checkout start(String provider, String userId, String planCode, String providerPlanId, String successUrl, String cancelUrl) {
        RecurringCheckout c = provider(provider).start(new RecurringStart(userId, planCode, providerPlanId, successUrl, cancelUrl));
        return new Checkout(provider, c.reference(), c.checkoutUrl());
    }

    @Override
    public void changePlan(String provider, String subscriptionRef, String providerPlanId, boolean atPeriodEnd) {
        provider(provider).changePlan(subscriptionRef, providerPlanId, atPeriodEnd);
    }

    @Override
    public void cancel(String provider, String subscriptionRef, boolean atPeriodEnd) {
        provider(provider).cancel(subscriptionRef, atPeriodEnd);
    }

    @Override
    public Optional<Instant> paidUntil(String provider, String subscriptionRef) {
        var state = provider(provider).fetch(subscriptionRef);
        return state != null && state.paidUntil(clock.instant()) ? Optional.of(state.currentPeriodEnd()) : Optional.empty();
    }

    @Override
    public List<String> providers() {
        return providers.all().stream().map(RecurringProvider::id).toList();
    }

    private RecurringProvider provider(String id) {
        return providers.get(id).orElseThrow(() -> new IllegalStateException("gateway_off: " + id));
    }
}
