package dev.tsk.auth.subscription.plan;

import dev.tsk.auth.core.audit.AuditTrail;
import dev.tsk.auth.core.model.BillingInterval;
import dev.tsk.auth.core.model.PlanPrice;
import dev.tsk.auth.core.model.PlanRecord;
import dev.tsk.auth.core.model.PlanStatus;
import dev.tsk.auth.core.model.PlanVersion;
import dev.tsk.auth.core.port.PlanCatalog;
import dev.tsk.auth.core.port.PlanStore;
import dev.tsk.auth.subscription.notify.PlanChangeNotifier;
import dev.tsk.auth.subscription.renewal.BillingGateway;

import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.NoSuchElementException;

/**
 * Default {@link PlanAdmin}: writes to the {@link PlanStore}, clears the catalog cache, records each change in the audit
 * trail and tells the plan administrators. When a {@link BillingGateway} is present, each recurring price of a new version
 * is first created at the gateways and their ids are kept on the price; if a gateway refuses, nothing is saved.
 */
public class TskPlanAdmin implements PlanAdmin {

    private static final String CODE = "[a-z0-9][a-z0-9_-]{0,62}";

    private final PlanStore store;
    private final PlanCatalog catalog;
    private final AuditTrail audit;
    private final PlanChangeNotifier notifier;
    private final BillingGateway billing;
    private final String freePlan;
    private final Clock clock;

    public TskPlanAdmin(PlanStore store, PlanCatalog catalog, AuditTrail audit, PlanChangeNotifier notifier, BillingGateway billing,
                        String freePlan, Clock clock) {
        this.store = store;
        this.catalog = catalog;
        this.audit = audit;
        this.notifier = notifier;
        this.billing = billing;
        this.freePlan = freePlan;
        this.clock = clock;
    }

    @Override
    public List<PlanRecord> list() {
        return store.list();
    }

    @Override
    public PlanRecord get(String code) {
        return store.find(code).orElseThrow(() -> new NoSuchElementException("unknown_plan"));
    }

    @Override
    public List<PlanVersion> versions(String code) {
        get(code);
        return store.versions(code);
    }

    @Override
    public PlanVersion create(PlanRequest request, String actor) {
        if (request == null) throw new IllegalArgumentException("body is required");
        String code = request.code() == null ? "" : request.code().trim().toLowerCase(Locale.ROOT);
        if (!code.matches(CODE)) throw new IllegalArgumentException("code must be lowercase letters, digits, - or _ (max 63)");
        PlanStatus status = request.status() == null ? PlanStatus.DRAFT : parse(request.status());
        if (status == PlanStatus.ARCHIVED) throw new IllegalArgumentException("a new plan can't be archived");
        if (store.find(code).isPresent()) throw new IllegalStateException("plan_exists");
        Instant now = clock.instant();
        PlanVersion first = withGatewayIds(new PlanVersion(code, 1, request.toLimits(code), checkedPrices(code, request), actor, now));
        if (!store.create(new PlanRecord(code, status, 1, now), first)) throw new IllegalStateException("plan_exists");
        changed("plan.create", code, null, "v1 " + status, actor);
        return first;
    }

    @Override
    public PlanVersion addVersion(String code, PlanRequest request, String actor) {
        if (request == null) throw new IllegalArgumentException("body is required");
        PlanRecord plan = get(code);
        PlanVersion next = withGatewayIds(new PlanVersion(code, plan.currentVersion() + 1, request.toLimits(code),
                checkedPrices(code, request), actor, clock.instant()));
        if (!store.addVersion(next, plan.currentVersion())) throw new IllegalStateException("plan_changed_meanwhile");
        changed("plan.version", code, "v" + plan.currentVersion(), "v" + next.version(), actor);
        return next;
    }

    @Override
    public PlanRecord setStatus(String code, PlanStatus status, String actor) {
        if (status == null) throw new IllegalArgumentException("status is required");
        PlanRecord plan = get(code);
        if (code.equals(freePlan) && status != PlanStatus.ACTIVE) throw new IllegalStateException("free_plan_stays_active");
        if (!store.setStatus(code, status)) throw new NoSuchElementException("unknown_plan");
        changed("plan.status", code, plan.status().name(), status.name(), actor);
        return plan.withStatus(status, clock.instant());
    }

    static PlanStatus parse(String s) {
        try {
            return PlanStatus.valueOf(s.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("status must be DRAFT, ACTIVE or ARCHIVED");
        }
    }

    /** The free plan is free: it can have no price. */
    private List<PlanPrice> checkedPrices(String code, PlanRequest request) {
        List<PlanPrice> prices = request.toPrices();
        if (code.equals(freePlan) && !prices.isEmpty()) throw new IllegalArgumentException("the free plan can't have a price");
        return prices;
    }

    private PlanVersion withGatewayIds(PlanVersion v) {
        if (billing == null || v.prices().isEmpty()) return v;
        List<PlanPrice> prices = new ArrayList<>();
        for (PlanPrice p : v.prices()) {
            prices.add(p.interval() == BillingInterval.ONE_TIME ? p : p.withProviderPlanIds(register(v, p)));
        }
        return new PlanVersion(v.code(), v.version(), v.limits(), prices, v.createdBy(), v.createdAt());
    }

    private java.util.Map<String, String> register(PlanVersion v, PlanPrice p) {
        try {
            return billing.register(v, p);
        } catch (RuntimeException e) {
            throw new IllegalStateException("gateway_refused_plan: " + e.getMessage(), e);
        }
    }

    private void changed(String action, String code, String from, String to, String actor) {
        catalog.refresh();
        if (audit != null) {
            AuditTrail.Entry entry = audit.record(action).subject("plan", code).change("plan", from, to);
            if (actor != null) entry.actor(actor, "user");
            entry.commit();
        }
        if (notifier != null) notifier.planChanged(code, (from == null ? "" : from + " -> ") + to, actor);
    }
}
