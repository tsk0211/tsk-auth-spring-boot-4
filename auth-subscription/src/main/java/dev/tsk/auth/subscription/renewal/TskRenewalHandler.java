package dev.tsk.auth.subscription.renewal;

import dev.tsk.auth.core.model.SubscriptionChange;
import dev.tsk.auth.core.model.SubscriptionInfo.Status;
import dev.tsk.auth.core.model.SubscriptionRecord;
import dev.tsk.auth.core.port.SubscriptionStore;
import dev.tsk.auth.core.port.SubscriptionUpdatePort;
import dev.tsk.auth.subscription.lifecycle.Changes;
import dev.tsk.auth.subscription.notify.SubscriptionNotifier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Instant;

/**
 * Default {@link RenewalHandler}. The gateway renews; this only records the outcome:
 * <ul>
 *   <li>{@code ACTIVATED}, or a first {@code RENEWED} for a subscription not seen yet: the user is on the plan, paid until
 *       the period end (asked from the gateway when the notice has none);</li>
 *   <li>{@code RENEWED}: a new period, and a plan change booked for the period end takes effect;</li>
 *   <li>{@code PAYMENT_FAILED}: {@code PAST_DUE}; the renewal job asks the user to pay again after the wait;</li>
 *   <li>{@code CANCELLED}: back to the free plan.</li>
 * </ul>
 * A notice older than the last change applied is ignored by the update port.
 */
public class TskRenewalHandler implements RenewalHandler {

    static final String SOURCE = "gateway";
    private static final Logger log = LoggerFactory.getLogger(TskRenewalHandler.class);

    private final SubscriptionStore store;
    private final SubscriptionUpdatePort updates;
    private final BillingGateway billing;
    private final SubscriptionNotifier notifier;
    private final String freePlan;

    public TskRenewalHandler(SubscriptionStore store, SubscriptionUpdatePort updates, BillingGateway billing,
                             SubscriptionNotifier notifier, String freePlan) {
        this.store = store;
        this.updates = updates;
        this.billing = billing;
        this.notifier = notifier;
        this.freePlan = freePlan;
    }

    @Override
    public void handle(RenewalNotice n) {
        SubscriptionRecord rec = n.subscriptionRef() == null ? null : store.findByProvider(n.provider(), n.subscriptionRef()).orElse(null);
        if (rec == null) {
            boolean starts = n.type() == RenewalNotice.Type.ACTIVATED || n.type() == RenewalNotice.Type.RENEWED;
            if (starts && n.userId() != null && n.planCode() != null) activate(n);
            else log.info("[tsk-auth/subscription] {} {} for unknown subscription {}; ignored", n.provider(), n.type(), n.subscriptionRef());
            return;
        }
        switch (n.type()) {
            case ACTIVATED, RENEWED -> renew(rec, n);
            case PAYMENT_FAILED -> updates.apply(SubscriptionChange.forUser(rec.userId()).status(Status.PAST_DUE).eventAt(n.at())
                    .source(SOURCE).actor(n.provider()).reason("payment_failed").build());
            case CANCELLED -> {
                updates.apply(Changes.toFree(rec.userId(), freePlan, SOURCE, n.provider(), "cancelled_at_gateway"));
                notifier.cancelled(rec.userId(), rec.planCode());
            }
        }
    }

    private void activate(RenewalNotice n) {
        updates.apply(SubscriptionChange.forUser(n.userId()).plan(n.planCode()).status(Status.ACTIVE).periodEnd(periodEnd(n))
                .provider(n.provider(), n.subscriptionRef()).renewal(true).noPendingPlan().noPaymentRetry().cancelAtPeriodEnd(false)
                .eventAt(n.at()).source(SOURCE).actor(n.provider()).reason("subscribed").build());
        notifier.started(n.userId(), n.planCode(), false);
    }

    private void renew(SubscriptionRecord rec, RenewalNotice n) {
        SubscriptionChange.Builder c = SubscriptionChange.forUser(rec.userId()).status(Status.ACTIVE).periodEnd(periodEnd(n))
                .renewal(true).noPaymentRetry().eventAt(n.at()).source(SOURCE).actor(n.provider()).reason("renewed");
        if (rec.pendingPlanCode() != null) c.plan(rec.pendingPlanCode()).noPendingPlan();
        SubscriptionRecord after = updates.apply(c.build());
        notifier.renewed(rec.userId(), after.planCode());
    }

    private Instant periodEnd(RenewalNotice n) {
        if (n.periodEnd() != null || billing == null) return n.periodEnd();
        return billing.paidUntil(n.provider(), n.subscriptionRef()).orElse(null);
    }
}
