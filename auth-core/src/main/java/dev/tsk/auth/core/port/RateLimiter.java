package dev.tsk.auth.core.port;

import java.time.Duration;

/**
 * Port for limiting how often one caller may use an endpoint: at most {@code limit} calls per {@code window} per key.
 * Unlike {@link AttemptTracker}, which locks a key out after failures, this counts every call and never blocks anyone
 * for longer than the rest of the current window.
 *
 * Default implementations: in-memory (one instance only) and Redis (shared), chosen the same way as
 * {@link AttemptTracker}. Provide your own {@code @Bean RateLimiter} to override.
 */
public interface RateLimiter {

    /**
     * Counts one call for {@code key} and says whether it is within the limit.
     *
     * @param key    who is calling, for example {@code "username-check:203.0.113.9"}
     * @param limit  calls allowed per window
     * @param window length of the window; it starts at the first call
     */
    Decision tryAcquire(String key, int limit, Duration window);

    /**
     * Whether {@code key} has already used up {@code limit} calls in the current window, without counting a call. Lets a
     * caller count only some events (for example failures) and still ask "is this key over the line?" before acting.
     * The default never limits, so a custom limiter that does not implement it simply gets no such protection.
     */
    default Decision peek(String key, int limit, Duration window) {
        return Decision.allow();
    }

    /**
     * Forgets every call counted for {@code key}, so it starts a fresh window. The default does nothing, so a custom
     * limiter that does not implement it keeps counting until the window ends.
     */
    default void reset(String key) {
        // nothing to forget by default
    }

    /** @param retryAfter how long until the window resets; only meaningful when {@code allowed} is false */
    record Decision(boolean allowed, Duration retryAfter) {
        public static Decision allow() { return new Decision(true, Duration.ZERO); }
        public static Decision deny(Duration retryAfter) { return new Decision(false, retryAfter); }
    }
}
