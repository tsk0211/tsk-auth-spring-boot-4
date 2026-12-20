package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.core.port.AttemptTracker;
import dev.tsk.auth.core.port.RateLimiter;

import java.time.Duration;
import java.util.Locale;
import java.util.Objects;
import java.util.function.Predicate;

/**
 * How many password-reset requests one email address may make. Every request counts, for a known address or not, so
 * the limit says nothing about which addresses exist.
 */
public final class RecoveryRequestLimit {

    static final String KEY_PREFIX = "forgot-password:";

    private final Predicate<String> allow;

    private RecoveryRequestLimit(Predicate<String> allow) {
        this.allow = allow;
    }

    /** At most {@code limit} requests per {@code window} for one address (the default: 5 per 15 minutes). */
    public static RecoveryRequestLimit of(RateLimiter limiter, int limit, Duration window) {
        Objects.requireNonNull(limiter, "limiter");
        if (limit < 1) throw new IllegalArgumentException("tsk.auth.forgot-password.request-limit must be at least 1");
        if (window == null || window.isZero() || window.isNegative()) {
            throw new IllegalArgumentException("tsk.auth.forgot-password.request-window must be positive");
        }
        return new RecoveryRequestLimit(key -> limiter.tryAcquire(key, limit, window).allowed());
    }

    /** Falls back to the login lockout's own limit, for code that builds the controller without a {@link RateLimiter}. */
    public static RecoveryRequestLimit of(AttemptTracker tracker) {
        Objects.requireNonNull(tracker, "tracker");
        return new RecoveryRequestLimit(key -> {
            if (tracker.isLocked(key)) return false;
            tracker.recordFailure(key);
            return true;
        });
    }

    /** Counts one request for {@code email} and says whether it may go ahead. */
    public boolean allow(String email) {
        return allow.test(KEY_PREFIX + email.trim().toLowerCase(Locale.ROOT));
    }
}
