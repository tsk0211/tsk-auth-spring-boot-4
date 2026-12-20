package dev.tsk.auth.core.port;

import java.time.Instant;
import java.util.Map;

/**
 * Usage counted against plan quotas: one counter per user, quota key and period (the period's start identifies it).
 * auth-subscription brings a JDBC implementation and the Mongo adapter a Mongo one; register your own bean to count
 * elsewhere (Redis, a metering service).
 */
public interface UsageStore {

    /** Adds {@code amount} (may be negative) to the counter, creating it at 0 first, and returns the new total. */
    long add(String userId, String key, Instant periodStart, long amount);

    /** The counter's total, 0 when there is none. */
    long get(String userId, String key, Instant periodStart);

    /** Every counter of the user in that period, by key. */
    Map<String, Long> all(String userId, Instant periodStart);
}
