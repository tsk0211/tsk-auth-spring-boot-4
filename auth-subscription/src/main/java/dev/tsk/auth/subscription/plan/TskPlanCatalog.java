package dev.tsk.auth.subscription.plan;

import dev.tsk.auth.core.model.PlanRecord;
import dev.tsk.auth.core.model.PlanVersion;
import dev.tsk.auth.core.port.PlanCatalog;
import dev.tsk.auth.core.port.PlanStore;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Default {@link PlanCatalog}: reads the {@link PlanStore} and keeps what it read for {@code ttl}. Versions never change,
 * so they are kept for good; the plan list and each plan's current version are read again once {@code ttl} has passed,
 * or at once after {@link #refresh()} (admin changes call it). With several instances, another instance sees an admin
 * change within {@code ttl}.
 */
public class TskPlanCatalog implements PlanCatalog {

    private record Timed<T>(T value, Instant at) { }

    private final PlanStore store;
    private final Duration ttl;
    private final Clock clock;
    private volatile Timed<List<PlanRecord>> plans;
    private final Map<String, PlanVersion> versions = new ConcurrentHashMap<>();

    public TskPlanCatalog(PlanStore store, Duration ttl, Clock clock) {
        this.store = store;
        this.ttl = ttl == null ? Duration.ofMinutes(1) : ttl;
        this.clock = clock;
    }

    @Override
    public List<PlanRecord> plans() {
        Timed<List<PlanRecord>> t = plans;
        Instant now = clock.instant();
        if (t == null || !now.isBefore(t.at().plus(ttl))) {
            t = new Timed<>(List.copyOf(store.list()), now);
            plans = t;
        }
        return t.value();
    }

    @Override
    public Optional<PlanRecord> plan(String code) {
        if (code == null) return Optional.empty();
        return plans().stream().filter(p -> p.code().equals(code)).findFirst();
    }

    @Override
    public Optional<PlanVersion> current(String code) {
        return plan(code).flatMap(p -> version(code, p.currentVersion()));
    }

    @Override
    public Optional<PlanVersion> version(String code, int version) {
        if (code == null || version <= 0) return Optional.empty();
        String key = code + '#' + version;
        PlanVersion v = versions.get(key);
        if (v != null) return Optional.of(v);
        Optional<PlanVersion> found = store.findVersion(code, version);
        found.ifPresent(f -> versions.put(key, f));
        return found;
    }

    /** Drops the cached plan list, so the next read goes to the store. */
    @Override
    public void refresh() {
        plans = null;
    }
}
