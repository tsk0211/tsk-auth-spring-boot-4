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
import org.springframework.context.SmartLifecycle;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * Default {@link RenewalJob}, on its own daemon thread every {@code check-interval}. For each subscription whose period
 * ended (suspended ones are left to admins):
 * <ul>
 *   <li>cancelled at period end, cancelled, expired, or a trial nobody paid for: back to the free plan;</li>
 *   <li>renewed by a gateway: the gateway is asked first, so a missed webhook is caught; if it says paid, the new period is
 *       recorded; else after {@code wait} the user is asked to pay again ({@code PAST_DUE}), and after a further
 *       {@code retry-window} the gateway subscription is cancelled, the user goes back to the free plan and is told to fix
 *       the payment method;</li>
 *   <li>not renewed by a gateway (assigned by an admin, or bought once): back to the free plan after {@code wait} plus
 *       {@code retry-window}.</li>
 * </ul>
 */
public class TskRenewalJob implements RenewalJob, SmartLifecycle {

    static final String SOURCE = "renewal-job";
    private static final Logger log = LoggerFactory.getLogger(TskRenewalJob.class);

    private final SubscriptionStore store;
    private final SubscriptionUpdatePort updates;
    private final BillingGateway billing;
    private final SubscriptionNotifier notifier;
    private final String freePlan;
    private final Duration wait;
    private final Duration retryWindow;
    private final Duration interval;
    private final int batchSize;
    private final Clock clock;
    private ScheduledExecutorService executor;

    public TskRenewalJob(SubscriptionStore store, SubscriptionUpdatePort updates, BillingGateway billing, SubscriptionNotifier notifier,
                         String freePlan, Duration wait, Duration retryWindow, Duration interval, int batchSize, Clock clock) {
        this.store = store;
        this.updates = updates;
        this.billing = billing;
        this.notifier = notifier;
        this.freePlan = freePlan;
        this.wait = wait == null ? Duration.ofDays(3) : wait;
        this.retryWindow = retryWindow == null ? Duration.ofDays(3) : retryWindow;
        this.interval = interval == null ? Duration.ofDays(1) : interval;
        this.batchSize = Math.max(1, batchSize);
        this.clock = clock;
    }

    @Override
    public int runOnce() {
        int changed = 0;
        for (SubscriptionRecord rec : store.findEnded(clock.instant(), freePlan, batchSize)) {
            try {
                if (settle(rec)) changed++;
            } catch (RuntimeException e) {
                log.warn("[tsk-auth/subscription] Could not settle the ended subscription of {}: {}", rec.userId(), e.toString());
            }
        }
        return changed;
    }

    /** Whether the subscription was changed. */
    boolean settle(SubscriptionRecord rec) {
        Instant now = clock.instant();
        if (rec.status() == Status.SUSPENDED || rec.periodEnd() == null) return false;
        if (rec.cancelAtPeriodEnd() || rec.status() == Status.CANCELLED) return end(rec, "cancelled_at_period_end", true);
        if (rec.status() == Status.EXPIRED) return end(rec, "expired", false);
        if (rec.status() == Status.TRIAL && !rec.providerManaged()) return end(rec, "trial_ended", false);
        if (!rec.providerManaged()) {
            return !now.isBefore(rec.periodEnd().plus(wait).plus(retryWindow)) && end(rec, "period_ended", false);
        }
        Optional<Instant> paid = paidUntil(rec);
        if (paid.isPresent()) return renew(rec, paid.get());
        if (rec.paymentRetryAt() == null) return !now.isBefore(rec.periodEnd().plus(wait)) && askToPay(rec, now);
        return !now.isBefore(rec.paymentRetryAt().plus(retryWindow)) && remove(rec);
    }

    private Optional<Instant> paidUntil(SubscriptionRecord rec) {
        if (billing == null) return Optional.empty();
        try {
            return billing.paidUntil(rec.provider(), rec.providerRef()).filter(end -> end.isAfter(clock.instant()));
        } catch (RuntimeException e) {
            log.warn("[tsk-auth/subscription] Could not ask {} about {}: {}", rec.provider(), rec.userId(), e.toString());
            return Optional.empty();
        }
    }

    private boolean renew(SubscriptionRecord rec, Instant end) {
        SubscriptionChange.Builder c = SubscriptionChange.forUser(rec.userId()).status(Status.ACTIVE).periodEnd(end).renewal(true)
                .noPaymentRetry().source(SOURCE).reason("renewal_found_at_gateway");
        if (rec.pendingPlanCode() != null) c.plan(rec.pendingPlanCode()).noPendingPlan();
        SubscriptionRecord after = updates.apply(c.build());
        notifier.renewed(rec.userId(), after.planCode());
        return true;
    }

    private boolean askToPay(SubscriptionRecord rec, Instant now) {
        updates.apply(SubscriptionChange.forUser(rec.userId()).status(Status.PAST_DUE).paymentRetryAt(now).source(SOURCE)
                .reason("renewal_not_paid").build());
        notifier.paymentFailed(rec.userId(), rec.planCode());
        return true;
    }

    private boolean remove(SubscriptionRecord rec) {
        if (billing != null) {
            try {
                billing.cancel(rec.provider(), rec.providerRef(), false);
            } catch (RuntimeException e) {
                log.warn("[tsk-auth/subscription] Could not cancel {} subscription of {}; removing it here anyway: {}", rec.provider(),
                        rec.userId(), e.toString());
            }
        }
        updates.apply(Changes.toFree(rec.userId(), freePlan, SOURCE, null, "payment_failed"));
        notifier.removed(rec.userId(), rec.planCode(), "payment_failed");
        return true;
    }

    private boolean end(SubscriptionRecord rec, String reason, boolean cancelled) {
        updates.apply(Changes.toFree(rec.userId(), freePlan, SOURCE, null, reason));
        if (cancelled) notifier.cancelled(rec.userId(), rec.planCode());
        else notifier.expired(rec.userId(), rec.planCode(), reason);
        return true;
    }

    @Override
    public synchronized void start() {
        if (executor != null) return;
        executor = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "tsk-auth-renewal");
            t.setDaemon(true);
            return t;
        });
        long ms = Math.max(1000, interval.toMillis());
        executor.scheduleWithFixedDelay(this::safeRun, Math.min(ms, 60_000), ms, TimeUnit.MILLISECONDS);
    }

    private void safeRun() {
        try {
            int n = runOnce();
            if (n > 0) log.info("[tsk-auth/subscription] Renewal job settled {} subscription(s)", n);
        } catch (RuntimeException e) {
            log.warn("[tsk-auth/subscription] Renewal job failed: {}", e.toString());
        }
    }

    @Override
    public synchronized void stop() {
        if (executor == null) return;
        executor.shutdownNow();
        executor = null;
    }

    @Override
    public synchronized boolean isRunning() {
        return executor != null;
    }
}
