package dev.tsk.auth.subscription.update;

import dev.tsk.auth.core.audit.AuditTrail;
import dev.tsk.auth.core.id.IdSpecs;
import dev.tsk.auth.core.model.PlanRecord;
import dev.tsk.auth.core.model.PlanStatus;
import dev.tsk.auth.core.model.SubscriptionChange;
import dev.tsk.auth.core.model.SubscriptionHistoryEntry;
import dev.tsk.auth.core.model.SubscriptionInfo.Status;
import dev.tsk.auth.core.model.SubscriptionRecord;
import dev.tsk.auth.core.port.IdGenerator;
import dev.tsk.auth.core.port.PlanCatalog;
import dev.tsk.auth.core.port.SubscriptionStore;
import dev.tsk.auth.core.port.SubscriptionUpdatePort;
import dev.tsk.auth.subscription.enforce.PlanChangePolicy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Clock;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

/**
 * Default {@link SubscriptionUpdatePort}. Each change is saved with optimistic locking (read, change, save only if
 * nobody saved in between, else read again), so a webhook and an admin can't overwrite each other. A change whose
 * {@code eventAt} is older than the last change applied is ignored, so a late webhook can't undo a newer one. Every
 * applied change is written to the subscription history and, when an audit trail exists, to it.
 */
public class TskSubscriptionUpdater implements SubscriptionUpdatePort {

    private static final Logger log = LoggerFactory.getLogger(TskSubscriptionUpdater.class);
    private static final int ATTEMPTS = 3;

    private final SubscriptionStore store;
    private final PlanCatalog plans;
    private final PlanChangePolicy planChange;
    private final AuditTrail audit;
    private final IdGenerator ids;
    private final Clock clock;

    public TskSubscriptionUpdater(SubscriptionStore store, PlanCatalog plans, PlanChangePolicy planChange,
                                  AuditTrail audit, IdGenerator ids, Clock clock) {
        this.store = store;
        this.plans = plans;
        this.planChange = planChange == null ? PlanChangePolicy.KEEP_VERSION : planChange;
        this.audit = audit;
        this.ids = Objects.requireNonNull(ids, "ids");
        this.clock = clock;
    }

    @Override
    public Optional<SubscriptionRecord> current(String userId) {
        return store.find(userId);
    }

    @Override
    public SubscriptionRecord apply(SubscriptionChange change) {
        for (int attempt = 1; attempt <= ATTEMPTS; attempt++) {
            SubscriptionRecord before = store.find(change.userId()).orElse(null);
            if (isStale(before, change)) {
                log.info("[tsk-auth/subscription] Ignored a change for {} from {}: older than the last one applied", change.userId(), change.source());
                return before;
            }
            SubscriptionRecord after = next(before, change);
            boolean saved = before == null ? store.insert(after) : store.update(after, before.rowVersion());
            if (saved) {
                record(before, after, change);
                return after;
            }
        }
        throw new IllegalStateException("subscription of " + change.userId() + " is being changed by someone else; try again");
    }

    private static boolean isStale(SubscriptionRecord before, SubscriptionChange change) {
        return before != null && change.eventAt() != null && before.lastEventAt() != null
                && change.eventAt().isBefore(before.lastEventAt());
    }

    private SubscriptionRecord next(SubscriptionRecord b, SubscriptionChange c) {
        Instant now = clock.instant();
        String code = c.planCode() != null ? c.planCode() : b == null ? null : b.planCode();
        if (code == null) throw new IllegalArgumentException("a plan is required for a new subscription");
        boolean planChanged = b == null || !code.equals(b.planCode());
        PlanRecord plan = plans.plan(code).orElseThrow(() -> new IllegalArgumentException("unknown plan: " + code));
        if (planChanged && plan.status() == PlanStatus.ARCHIVED) {
            throw new IllegalArgumentException("plan " + code + " is archived");
        }
        int version = planChanged || planChange == PlanChangePolicy.IMMEDIATE
                || planChange == PlanChangePolicy.ON_RENEWAL && c.renewal() ? plan.currentVersion() : b.planVersion();
        Status status = c.status() != null ? c.status() : b == null ? Status.ACTIVE : b.status();
        Instant periodEnd = c.clearPeriodEnd() ? null : c.periodEnd() != null ? c.periodEnd() : b == null ? null : b.periodEnd();
        Instant periodStart = b == null || c.renewal() || planChanged ? now : b.periodStart();
        boolean periodMoved = b == null || !Objects.equals(periodEnd, b.periodEnd()) || status != b.status();
        Instant graceUntil = periodMoved ? null : b.graceUntil();
        boolean cancelAtEnd = c.cancelAtPeriodEnd() != null ? c.cancelAtPeriodEnd() : b != null && b.cancelAtPeriodEnd();
        String provider = c.clearProvider() ? null : c.provider() != null ? c.provider() : b == null ? null : b.provider();
        String providerRef = c.clearProvider() ? null : c.providerRef() != null ? c.providerRef() : b == null ? null : b.providerRef();
        Instant eventAt = c.eventAt() != null ? c.eventAt() : now;
        Instant last = b != null && b.lastEventAt() != null && b.lastEventAt().isAfter(eventAt) ? b.lastEventAt() : eventAt;
        long rowVersion = b == null ? 1 : b.rowVersion() + 1;
        return new SubscriptionRecord(c.userId(), code, version, status, periodStart, periodEnd, graceUntil, cancelAtEnd,
                provider, providerRef, last, rowVersion, now, pendingPlan(b, c), paymentRetryAt(b, c),
                c.trialUsed() != null ? c.trialUsed() : b != null && b.trialUsed());
    }

    private String pendingPlan(SubscriptionRecord b, SubscriptionChange c) {
        if (c.clearPendingPlan()) return null;
        if (c.pendingPlan() == null) return b == null ? null : b.pendingPlanCode();
        PlanRecord pending = plans.plan(c.pendingPlan()).orElseThrow(() -> new IllegalArgumentException("unknown plan: " + c.pendingPlan()));
        if (pending.status() == PlanStatus.ARCHIVED) throw new IllegalArgumentException("plan " + pending.code() + " is archived");
        return pending.code();
    }

    private static Instant paymentRetryAt(SubscriptionRecord b, SubscriptionChange c) {
        if (c.clearPaymentRetry()) return null;
        return c.paymentRetryAt() != null ? c.paymentRetryAt() : b == null ? null : b.paymentRetryAt();
    }

    private void record(SubscriptionRecord before, SubscriptionRecord after, SubscriptionChange c) {
        String fromPlan = before == null ? null : before.planCode() + "@" + before.planVersion();
        String toPlan = after.planCode() + "@" + after.planVersion();
        String fromStatus = before == null ? null : before.status().name();
        try {
            store.appendHistory(new SubscriptionHistoryEntry(ids.generate(IdSpecs.SUBSCRIPTION_HISTORY), after.userId(), after.updatedAt(),
                    c.source(), c.actor(), c.reason(), fromPlan, toPlan, fromStatus, after.status().name()));
        } catch (RuntimeException e) {
            log.warn("[tsk-auth/subscription] Saved the change for {} but not its history: {}", after.userId(), e.toString());
        }
        if (audit == null) return;
        AuditTrail.Entry entry = audit.record("subscription.change").subject("user", after.userId())
                .change("plan", fromPlan, toPlan).change("status", fromStatus, after.status().name())
                .change("periodEnd", before == null ? null : before.periodEnd(), after.periodEnd())
                .meta("source", c.source());
        if (c.reason() != null) entry.meta("reason", c.reason());
        if (c.actor() != null) entry.actor(c.actor(), "admin".equals(c.source()) ? "user" : c.source());
        entry.commit();
    }
}
