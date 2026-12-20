package dev.tsk.auth.autoconfigure.security;

import dev.tsk.auth.core.port.RefreshTokenReuseDetector;

import java.time.Clock;
import java.time.Duration;
import java.util.Comparator;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * In-memory refresh-token-reuse detector.
 *
 * Tracks the next-expected token version per session, and when it last moved, in a plain map. Single-instance safe —
 * fine for the sample app and single-node deployments. State is lost on restart, which means a stale token replayed
 * immediately after a restart would be silently accepted (no prior version is known, so anything presented first is
 * trusted) — the same category of trade-off already accepted by InMemoryAttemptTracker for lockout state.
 *
 * For multi-instance / multi-domain deployments, override with a distributed implementation
 * (e.g. Redis-backed): @Bean RefreshTokenReuseDetector myDetector(...) { ... }
 */
public class InMemoryRefreshTokenReuseDetector implements RefreshTokenReuseDetector {

    /** Default grace window, the same as {@code tsk.auth.session.refresh-reuse-grace}. */
    public static final Duration DEFAULT_GRACE = Duration.ofSeconds(10);

    static final int MAX_ENTRIES = 100_000;
    /** When full, the least recently refreshed tenth is dropped, not the whole map. */
    static final int EVICT_TO = MAX_ENTRIES - MAX_ENTRIES / 10;

    /** next: the version the next refresh must present; advancedAtMs: when it last moved. */
    private record State(long next, long advancedAtMs) {}

    private final ConcurrentHashMap<String, State> sessions = new ConcurrentHashMap<>();
    private final long graceMs;
    private final Clock clock;

    public InMemoryRefreshTokenReuseDetector() {
        this(DEFAULT_GRACE);
    }

    public InMemoryRefreshTokenReuseDetector(Duration grace) {
        this(grace, Clock.systemUTC());
    }

    InMemoryRefreshTokenReuseDetector(Duration grace, Clock clock) {
        this.graceMs = grace == null || grace.isNegative() ? 0 : grace.toMillis();
        this.clock = clock;
    }

    @Override
    public boolean tryAdvance(String sessionId, long presentedVersion) {
        evictIfOversized();
        long now = clock.millis();
        boolean[] accepted = new boolean[1];
        // One atomic compute(): of two calls presenting the same version, exactly one finds it current.
        sessions.compute(sessionId, (key, state) -> {
            if (state == null || state.next() == presentedVersion) {
                accepted[0] = true;
                return new State(presentedVersion + 1, now);
            }
            accepted[0] = false;
            return state; // leave tracked state untouched on a mismatch
        });
        return accepted[0];
    }

    @Override
    public boolean isRecentlySuperseded(String sessionId, long presentedVersion) {
        if (graceMs == 0) return false;
        State state = sessions.get(sessionId);
        return state != null
                && state.next() == presentedVersion + 1
                && clock.millis() - state.advancedAtMs() <= graceMs;
    }

    @Override
    public void forget(String sessionId) {
        sessions.remove(sessionId);
    }

    int size() {
        return sessions.size();
    }

    /**
     * Keeps memory bounded for long-running instances. These entries have no natural expiry (a session inside its
     * refresh-token lifetime always has one), so when the map is full the sessions refreshed longest ago are dropped
     * until it is back to {@link #EVICT_TO}. A dropped session accepts the next version it presents, the same trade-off
     * as a restart, but only for those idle sessions rather than for every session at once.
     */
    private void evictIfOversized() {
        if (sessions.size() < MAX_ENTRIES) return;
        synchronized (this) {
            int excess = sessions.size() - EVICT_TO;
            if (excess <= 0) return;
            sessions.entrySet().stream()
                    .sorted(Comparator.comparingLong(e -> e.getValue().advancedAtMs()))
                    .limit(excess)
                    .map(Map.Entry::getKey)
                    .toList()
                    .forEach(sessions::remove);
        }
    }
}
