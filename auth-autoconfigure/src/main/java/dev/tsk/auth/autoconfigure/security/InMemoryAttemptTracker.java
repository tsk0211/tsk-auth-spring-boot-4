package dev.tsk.auth.autoconfigure.security;

import dev.tsk.auth.core.port.AttemptTracker;

import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.ConcurrentHashMap;

/**
 * In-memory attempt tracker with configurable threshold and lockout duration.
 *
 * Policy: maxAttempts consecutive failures → lockoutDuration lockout.
 * Default (tsk.auth.session.lockout-*): 5 failures → 15-minute lockout. The failure that reaches the limit locks,
 * so a limit of N locks on the N-th failure.
 *
 * BUG-9 fix: entries that never reached the lockout threshold (e.g. 5 failed attempts,
 * then the attacker gave up) would accumulate forever. We now enforce a hard cap on
 * the map size: when it exceeds MAX_ENTRIES, all expired + non-locked entries are swept.
 * If the map is still full after the sweep, the new entry is still recorded — we prefer
 * a small over-count to silently dropping rate-limit state.
 *
 * Single-instance safe. For multi-instance deployments, override with a Redis-backed
 * implementation: @Bean AttemptTracker myTracker(StringRedisTemplate r) { ... }
 */
public class InMemoryAttemptTracker implements AttemptTracker {

    private static final int MAX_ENTRIES = 100_000;

    private final int      maxAttempts;
    private final Duration lockoutDuration;

    private record Attempt(int count, Instant lockedUntil, Instant lastSeen) {}

    private final ConcurrentHashMap<String, Attempt> map = new ConcurrentHashMap<>();

    public InMemoryAttemptTracker(int maxAttempts, Duration lockoutDuration) {
        if (maxAttempts < 1) throw new IllegalArgumentException("maxAttempts must be at least 1");
        this.maxAttempts     = maxAttempts;
        this.lockoutDuration = lockoutDuration;
    }

    @Override
    public boolean isLocked(String key) {
        Attempt a = map.get(key);
        if (a == null || a.lockedUntil() == null) return false;
        if (Instant.now().isBefore(a.lockedUntil())) return true;
        map.remove(key);   // lockout expired — clean up eagerly
        return false;
    }

    @Override
    public void recordFailure(String key) {
        evictIfOversized();
        // compute, not merge with a fixed first value: the first failure must be checked against the limit too,
        // or a limit of 1 would need two failures.
        map.compute(key, (k, existing) -> {
            Instant now = Instant.now();
            int newCount = existing == null ? 1 : existing.count() + 1;
            return new Attempt(newCount, newCount >= maxAttempts ? now.plus(lockoutDuration) : null, now);
        });
    }

    @Override
    public void recordSuccess(String key) {
        map.remove(key);
    }

    /**
     * When the map exceeds MAX_ENTRIES, remove all entries whose lockout has
     * expired or that have never been locked (just had failed attempts but no
     * lockout yet). This keeps memory bounded without a background thread.
     *
     * Eviction runs at most once per recordFailure() call that finds the map over-sized,
     * so cost is amortized — O(n) sweep is rare, typically triggered by sustained
     * attack traffic which is exactly when we need to keep state anyway.
     */
    private void evictIfOversized() {
        if (map.size() < MAX_ENTRIES) return;
        Instant now = Instant.now();
        map.entrySet().removeIf(e -> {
            Attempt a = e.getValue();
            if (a.lockedUntil() == null) return true;                        // never locked — evict
            return !now.isBefore(a.lockedUntil());                           // lockout expired — evict
        });
    }
}
