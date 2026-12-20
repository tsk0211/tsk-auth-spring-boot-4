package dev.tsk.auth.subscription.quota;

import java.time.Instant;

/**
 * Where one quota stands for a user in the current period. {@code limit} 0 means unlimited. {@code allowed} says whether
 * the use asked for may go ahead (in enforce mode it is refused when it would pass the limit; warn and off modes allow it).
 */
public record QuotaResult(String key, long used, long limit, boolean allowed, Instant periodStart) {

    public boolean unlimited() {
        return limit <= 0;
    }

    /** How much is left, or {@link Long#MAX_VALUE} when unlimited. */
    public long remaining() {
        return unlimited() ? Long.MAX_VALUE : Math.max(0, limit - used);
    }
}
