package dev.tsk.auth.subscription.payments;

import dev.tsk.auth.core.model.BillingInterval;
import dev.tsk.auth.core.model.PlanPrice;
import dev.tsk.auth.core.model.PlanRecord;
import dev.tsk.auth.core.model.PlanStatus;
import dev.tsk.auth.core.model.PlanVersion;
import dev.tsk.auth.core.model.SubscriptionChange;
import dev.tsk.auth.core.model.SubscriptionInfo;
import dev.tsk.auth.core.model.SubscriptionPlan;
import dev.tsk.auth.core.model.SubscriptionRecord;
import dev.tsk.auth.core.port.PlanCatalog;
import dev.tsk.auth.core.port.SubscriptionUpdatePort;
import dev.tsk.payments.model.Money;
import dev.tsk.payments.model.Payable;
import dev.tsk.payments.model.Payment;
import dev.tsk.payments.model.PaymentFlow;
import dev.tsk.payments.model.PaymentMode;
import dev.tsk.payments.model.PaymentStatus;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/** Selling plans through tsk-payments: the price comes from the plan catalog, and a verified payment extends the subscription. */
class PlanPaymentsBridgeTest {

    private static final Instant NOW = Instant.parse("2026-12-17T10:00:00Z");

    private final Map<String, PlanRecord> plans = new HashMap<>();
    private final Map<String, PlanVersion> versions = new HashMap<>();
    private final List<SubscriptionChange> applied = new ArrayList<>();
    private SubscriptionRecord current;

    private final PlanCatalog catalog = new PlanCatalog() {
        @Override public List<PlanRecord> plans() { return List.copyOf(plans.values()); }
        @Override public Optional<PlanRecord> plan(String code) { return Optional.ofNullable(plans.get(code)); }
        @Override public Optional<PlanVersion> current(String code) { return Optional.ofNullable(versions.get(code)); }
        @Override public Optional<PlanVersion> version(String code, int v) { return current(code).filter(x -> x.version() == v); }
    };

    private final SubscriptionUpdatePort subscriptions = new SubscriptionUpdatePort() {
        @Override public SubscriptionRecord apply(SubscriptionChange c) {
            applied.add(c);
            current = new SubscriptionRecord(c.userId(), c.planCode(), 1, c.status(), NOW, c.clearPeriodEnd() ? null : c.periodEnd(),
                    null, false, c.provider(), c.providerRef(), c.eventAt(), 0, NOW, null, null, false);
            return current;
        }
        @Override public Optional<SubscriptionRecord> current(String userId) { return Optional.ofNullable(current); }
    };

    private final TskPlanPayableResolver resolver = new TskPlanPayableResolver(catalog, null);
    private final TskPlanPaymentListener listener = new TskPlanPaymentListener(subscriptions, null, Clock.fixed(NOW, ZoneOffset.UTC));

    private void plan(String code, PlanStatus status, PlanPrice... prices) {
        plans.put(code, new PlanRecord(code, status, 2, NOW));
        versions.put(code, new PlanVersion(code, 2, new SubscriptionPlan(), List.of(prices), "admin", NOW));
    }

    private Payment paid(Payable item, String id) {
        return new Payment(id, "user-1", item.itemType(), item.itemId(), 1, item.title(), item.unitPrice(), PaymentFlow.QR, Set.of(),
                "razorpay", PaymentMode.TEST, "qr_" + id, "pay_" + id, PaymentStatus.PAID, null, null, NOW, NOW, NOW, null, false,
                item.attributes());
    }

    @Test
    void priceIsTheCurrentPlanVersionsPriceInTheAskedCurrency() {
        plan("pro", PlanStatus.ACTIVE, new PlanPrice("INR", 50000, BillingInterval.MONTH, 1), new PlanPrice("USD", 600, BillingInterval.MONTH, 1));

        Payable inr = resolver.resolve("plan", "pro", "INR", "user-1").orElseThrow();
        assertThat(inr.unitPrice()).isEqualTo(new Money("INR", 50000));
        assertThat(inr.maxQuantity()).isEqualTo(1);
        assertThat(inr.attributes()).containsEntry("planVersion", "2").containsEntry("interval", "MONTH");
        assertThat(resolver.resolve("plan", "pro", null, "user-1").orElseThrow().unitPrice().currency()).isEqualTo("INR");
        assertThat(resolver.resolve("plan", "pro", "EUR", "user-1")).isEmpty();
    }

    @Test
    void freeDraftArchivedAndUnknownPlansAreNotForSale() {
        plan("free", PlanStatus.ACTIVE);
        plan("draft", PlanStatus.DRAFT, new PlanPrice("INR", 100, BillingInterval.MONTH, 1));
        plan("old", PlanStatus.ARCHIVED, new PlanPrice("INR", 100, BillingInterval.MONTH, 1));
        assertThat(resolver.resolve("plan", "free", "INR", "u")).isEmpty();
        assertThat(resolver.resolve("plan", "draft", "INR", "u")).isEmpty();
        assertThat(resolver.resolve("plan", "old", "INR", "u")).isEmpty();
        assertThat(resolver.resolve("plan", "nope", "INR", "u")).isEmpty();
        assertThat(resolver.supports("credits")).isFalse();
    }

    @Test
    void paymentActivatesTheSubscriptionForOnePeriod() {
        plan("pro", PlanStatus.ACTIVE, new PlanPrice("INR", 50000, BillingInterval.MONTH, 1));
        Payment p = paid(resolver.resolve("plan", "pro", "INR", "user-1").orElseThrow(), "p1");

        listener.onPaid(p);

        SubscriptionChange c = applied.get(0);
        assertThat(c.userId()).isEqualTo("user-1");
        assertThat(c.planCode()).isEqualTo("pro");
        assertThat(c.status()).isEqualTo(SubscriptionInfo.Status.ACTIVE);
        assertThat(c.periodEnd()).isEqualTo(Instant.parse("2027-01-17T10:00:00Z"));
        assertThat(c.providerRef()).isEqualTo("p1");
        assertThat(c.source()).isEqualTo("tsk-payments");
    }

    @Test
    void theSamePaymentNeverExtendsTwice() {
        plan("pro", PlanStatus.ACTIVE, new PlanPrice("INR", 50000, BillingInterval.MONTH, 1));
        Payment p = paid(resolver.resolve("plan", "pro", "INR", "user-1").orElseThrow(), "p1");
        listener.onPaid(p);
        listener.onPaid(p);
        assertThat(applied).hasSize(1);
    }

    @Test
    void renewalStacksOnTheTimeLeft() {
        plan("pro", PlanStatus.ACTIVE, new PlanPrice("INR", 50000, BillingInterval.YEAR, 1));
        Payable item = resolver.resolve("plan", "pro", "INR", "user-1").orElseThrow();
        listener.onPaid(paid(item, "p1"));
        listener.onPaid(paid(item, "p2"));
        assertThat(applied.get(1).periodEnd()).isEqualTo(Instant.parse("2028-12-17T10:00:00Z"));
    }

    @Test
    void oneTimePlanHasNoEnd() {
        plan("lifetime", PlanStatus.ACTIVE, new PlanPrice("INR", 999900, BillingInterval.ONE_TIME, 1));
        listener.onPaid(paid(resolver.resolve("plan", "lifetime", "INR", "user-1").orElseThrow(), "p1"));
        assertThat(applied.get(0).clearPeriodEnd()).isTrue();
    }

    @Test
    void refundCancelsOnlyTheSubscriptionThatPaymentBought() {
        plan("pro", PlanStatus.ACTIVE, new PlanPrice("INR", 50000, BillingInterval.MONTH, 1));
        Payable item = resolver.resolve("plan", "pro", "INR", "user-1").orElseThrow();
        Payment first = paid(item, "p1");
        Payment second = paid(item, "p2");
        listener.onPaid(first);
        listener.onPaid(second);

        listener.onRevoked(first);
        assertThat(applied).hasSize(2);

        listener.onRevoked(second);
        assertThat(applied).hasSize(3);
        assertThat(applied.get(2).status()).isEqualTo(SubscriptionInfo.Status.CANCELLED);
    }
}
