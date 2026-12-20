package dev.tsk.auth.autoconfigure.security;

import dev.tsk.auth.core.port.RateLimiter;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Fixed-window limiter held in memory: the first call for a key starts a window, calls past the limit are refused until
 * it ends, then the next call starts a fresh one.
 *
 * Single-instance only: with several instances each keeps its own count, so a caller gets up to N times the limit.
 * Provide a StringRedisTemplate bean (see {@link RedisRateLimiter}) for a shared limit.
 *
 * Memory is bounded: when the map grows past {@link #MAX_ENTRIES}, expired windows are swept. If it is still full the
 * new key is counted anyway, preferring a small over-count to silently dropping limit state.
 */
public class InMemoryRateLimiter implements RateLimiter {

    static final int MAX_ENTRIES = 100_000;

    private record Window(Instant start, int count) {}

    private final ConcurrentHashMap<String, Window> windows = new ConcurrentHashMap<>();
    private final Clock clock;

    public InMemoryRateLimiter() {
        this(Clock.systemUTC());
    }

    InMemoryRateLimiter(Clock clock) {
        this.clock = clock;
    }

    @Override
    public Decision tryAcquire(String key, int limit, Duration window) {
        Instant now = clock.instant();
        if (windows.size() >= MAX_ENTRIES) sweep(now, window);

        Window updated = windows.compute(key, (k, current) -> {
            if (current == null || !now.isBefore(current.start().plus(window))) return new Window(now, 1);
            return new Window(current.start(), current.count() + 1);
        });

        if (updated.count() <= limit) return Decision.allow();
        Duration wait = Duration.between(now, updated.start().plus(window));
        return Decision.deny(wait.isNegative() ? Duration.ZERO : wait);
    }

    @Override
    public Decision peek(String key, int limit, Duration window) {
        Instant now = clock.instant();
        Window current = windows.get(key);
        if (current == null || !now.isBefore(current.start().plus(window)) || current.count() < limit) return Decision.allow();
        Duration wait = Duration.between(now, current.start().plus(window));
        return Decision.deny(wait.isNegative() ? Duration.ZERO : wait);
    }

    @Override
    public void reset(String key) {
        windows.remove(key);
    }

    private void sweep(Instant now, Duration window) {
        windows.entrySet().removeIf(e -> !now.isBefore(e.getValue().start().plus(window)));
    }
}
