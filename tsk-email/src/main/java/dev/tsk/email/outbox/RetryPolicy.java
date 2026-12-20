package dev.tsk.email.outbox;

import java.time.Duration;
import java.util.concurrent.ThreadLocalRandom;

/**
 * When to try a failed message again: {@code initialBackoff * multiplier^(attempt-1)}, capped at {@code maxBackoff},
 * with up to 20% random spread so many failed messages do not all retry in the same second. After
 * {@code maxAttempts} attempts the message is dead.
 */
public record RetryPolicy(int maxAttempts, Duration initialBackoff, double multiplier, Duration maxBackoff) {

    public static final RetryPolicy DEFAULT = new RetryPolicy(6, Duration.ofSeconds(30), 2.0, Duration.ofMinutes(30));

    public RetryPolicy {
        if (maxAttempts < 1) throw new IllegalArgumentException("max-attempts must be at least 1");
        if (initialBackoff == null || initialBackoff.isNegative() || initialBackoff.isZero()) {
            throw new IllegalArgumentException("initial-backoff must be positive");
        }
        if (multiplier < 1.0) throw new IllegalArgumentException("multiplier must be at least 1");
        if (maxBackoff == null || maxBackoff.compareTo(initialBackoff) < 0) {
            throw new IllegalArgumentException("max-backoff must be at least initial-backoff");
        }
    }

    /** @param attempts attempts made so far (at least 1) */
    public boolean exhausted(int attempts) {
        return attempts >= maxAttempts;
    }

    /** The wait before the next attempt, after {@code attempts} failed ones. */
    public Duration delayAfter(int attempts) {
        double millis = initialBackoff.toMillis() * Math.pow(multiplier, Math.max(0, attempts - 1));
        long capped = (long) Math.min(millis, maxBackoff.toMillis());
        long spread = capped / 5;
        long jitter = spread == 0 ? 0 : ThreadLocalRandom.current().nextLong(-spread, spread + 1);
        return Duration.ofMillis(Math.max(1, Math.min(maxBackoff.toMillis(), capped + jitter)));
    }
}
