package dev.tsk.auth.subscription.payments;

import dev.tsk.auth.core.model.BillingInterval;
import dev.tsk.auth.core.model.SubscriptionChange;
import dev.tsk.auth.core.model.SubscriptionRecord;
import dev.tsk.auth.core.port.SubscriptionUpdatePort;
import dev.tsk.payments.model.Money;
import dev.tsk.payments.model.Payment;
import dev.tsk.payments.model.PaymentFlow;
import dev.tsk.payments.model.PaymentMode;
import dev.tsk.payments.model.PaymentStatus;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/** How far one payment moves the period end, read from the plan's interval and the quantity bought. */
class TskPlanPaymentListenerPeriodTest {

    private static final Instant NOW = Instant.parse("2026-12-17T10:00:00Z");

    private final List<SubscriptionChange> applied = new ArrayList<>();
    private final SubscriptionUpdatePort updates = new SubscriptionUpdatePort() {
        @Override public SubscriptionRecord apply(SubscriptionChange c) { applied.add(c); return null; }
        @Override public Optional<SubscriptionRecord> current(String userId) { return Optional.empty(); }
    };
    private final TskPlanPaymentListener listener =
            new TskPlanPaymentListener(updates, " membership ", java.time.Clock.fixed(NOW, java.time.ZoneOffset.UTC));

    private static Payment payment(int quantity, String interval, String count) {
        Map<String, String> attrs = new HashMap<>();
        if (interval != null) attrs.put(TskPlanPayableResolver.ATTR_INTERVAL, interval);
        if (count != null) attrs.put(TskPlanPayableResolver.ATTR_INTERVAL_COUNT, count);
        return new Payment("p1", "user-1", "membership", "pro", quantity, "Pro", new Money("INR", 100), PaymentFlow.QR, Set.of(),
                "razorpay", PaymentMode.TEST, "qr", "pay", PaymentStatus.PAID, null, null, NOW, NOW, NOW, null, false, attrs);
    }

    private Instant endAfter(Payment p) {
        applied.clear();
        listener.onPaid(p);
        return applied.get(0).periodEnd();
    }

    @Test
    void eachIntervalMovesTheEndByItsLength() {
        assertThat(TskPlanPaymentListener.extend(NOW, BillingInterval.DAY, 3)).isEqualTo(NOW.plusSeconds(3 * 86_400));
        assertThat(TskPlanPaymentListener.extend(NOW, BillingInterval.WEEK, 1)).isEqualTo(NOW.plusSeconds(7 * 86_400));
        assertThat(TskPlanPaymentListener.extend(NOW, BillingInterval.YEAR, 1)).isEqualTo(Instant.parse("2027-12-17T10:00:00Z"));
        assertThat(TskPlanPaymentListener.extend(NOW, BillingInterval.ONE_TIME, 5)).isEqualTo(NOW);
    }

    @Test
    void theQuantityAndIntervalCountMultiply() {
        assertThat(endAfter(payment(2, "WEEK", "2"))).isEqualTo(NOW.plusSeconds(28 * 86_400));
    }

    @Test
    void aMissingOrBadIntervalMeansOneMonth() {
        assertThat(endAfter(payment(1, null, null))).isEqualTo(Instant.parse("2027-01-17T10:00:00Z"));
        assertThat(endAfter(payment(1, "FORTNIGHT", "x"))).isEqualTo(Instant.parse("2027-01-17T10:00:00Z"));
        assertThat(endAfter(payment(0, "DAY", "0"))).as("at least one of each").isEqualTo(NOW.plusSeconds(86_400));
    }

    @Test
    void onlyItsOwnItemTypeIsHandled() {
        assertThat(listener.supports("membership")).isTrue();
        assertThat(listener.supports("plan")).isFalse();
        assertThat(new TskPlanPaymentListener(updates, null, null).supports(TskPlanPayableResolver.ITEM_TYPE)).isTrue();
    }
}
