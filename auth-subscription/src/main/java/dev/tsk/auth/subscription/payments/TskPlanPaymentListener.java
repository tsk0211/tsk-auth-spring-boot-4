package dev.tsk.auth.subscription.payments;

import dev.tsk.auth.core.model.BillingInterval;
import dev.tsk.auth.core.model.SubscriptionChange;
import dev.tsk.auth.core.model.SubscriptionInfo;
import dev.tsk.auth.core.model.SubscriptionRecord;
import dev.tsk.auth.core.port.SubscriptionUpdatePort;
import dev.tsk.payments.api.TskPaymentListener;
import dev.tsk.payments.model.Payment;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;

/**
 * Turns a verified plan payment into a subscription change. tsk-payments calls it only after the gateway confirmed the
 * payment, so this class trusts the {@link Payment} it is given. The payment id is stored as the provider reference:
 * a repeated call for the same payment changes nothing, and a refund only cancels the subscription that payment bought.
 */
public class TskPlanPaymentListener implements TskPaymentListener {

    static final String SOURCE = "tsk-payments";
    static final String REVOKED = ":revoked";

    private final SubscriptionUpdatePort subscriptions;
    private final String itemType;
    private final Clock clock;

    public TskPlanPaymentListener(SubscriptionUpdatePort subscriptions, String itemType, Clock clock) {
        this.subscriptions = subscriptions;
        this.itemType = itemType == null || itemType.isBlank() ? TskPlanPayableResolver.ITEM_TYPE : itemType.trim();
        this.clock = clock == null ? Clock.systemUTC() : clock;
    }

    @Override
    public boolean supports(String type) {
        return itemType.equals(type);
    }

    @Override
    public void onPaid(Payment payment) {
        if (holds(payment, payment.id())) return;
        Instant now = clock.instant();
        SubscriptionChange.Builder change = SubscriptionChange.forUser(payment.buyerId())
                .plan(payment.itemId())
                .status(SubscriptionInfo.Status.ACTIVE)
                .provider(payment.provider(), payment.id())
                .eventAt(now)
                .renewal(true)
                .source(SOURCE)
                .reason("payment");
        BillingInterval interval = interval(payment);
        if (interval == BillingInterval.ONE_TIME) {
            change.noPeriodEnd();
        } else {
            change.periodEnd(extend(periodStart(payment, now), interval, count(payment)));
        }
        subscriptions.apply(change.build());
    }

    @Override
    public void onRevoked(Payment payment) {
        if (!holds(payment, payment.id())) return;
        subscriptions.apply(SubscriptionChange.forUser(payment.buyerId())
                .plan(payment.itemId())
                .status(SubscriptionInfo.Status.CANCELLED)
                .provider(payment.provider(), payment.id() + REVOKED)
                .eventAt(clock.instant())
                .source(SOURCE)
                .reason("refund_or_chargeback")
                .build());
    }

    /** Whether the buyer's subscription is the one recorded for {@code ref} with this payment's provider. */
    private boolean holds(Payment payment, String ref) {
        return subscriptions.current(payment.buyerId())
                .filter(s -> payment.provider() != null && payment.provider().equals(s.provider()))
                .map(s -> ref.equals(s.providerRef()))
                .orElse(false);
    }

    /** A renewal of the same plan stacks on the time left; a new plan starts now. */
    private Instant periodStart(Payment payment, Instant now) {
        return subscriptions.current(payment.buyerId())
                .filter(s -> payment.itemId().equals(s.planCode()))
                .filter(s -> s.status() == SubscriptionInfo.Status.ACTIVE)
                .map(SubscriptionRecord::periodEnd)
                .filter(end -> end != null && end.isAfter(now))
                .orElse(now);
    }

    static Instant extend(Instant from, BillingInterval interval, int count) {
        ZonedDateTime t = from.atZone(ZoneOffset.UTC);
        return switch (interval) {
            case DAY -> t.plusDays(count).toInstant();
            case WEEK -> t.plusWeeks(count).toInstant();
            case MONTH -> t.plusMonths(count).toInstant();
            case YEAR -> t.plusYears(count).toInstant();
            case ONE_TIME -> from;
        };
    }

    private static BillingInterval interval(Payment payment) {
        String v = payment.attributes().get(TskPlanPayableResolver.ATTR_INTERVAL);
        try {
            return v == null ? BillingInterval.MONTH : BillingInterval.valueOf(v);
        } catch (IllegalArgumentException e) {
            return BillingInterval.MONTH;
        }
    }

    private static int count(Payment payment) {
        String v = payment.attributes().get(TskPlanPayableResolver.ATTR_INTERVAL_COUNT);
        try {
            int n = v == null ? 1 : Integer.parseInt(v);
            return Math.max(1, n) * Math.max(1, payment.quantity());
        } catch (NumberFormatException e) {
            return Math.max(1, payment.quantity());
        }
    }
}
