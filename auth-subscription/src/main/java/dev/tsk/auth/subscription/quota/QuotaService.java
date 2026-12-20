package dev.tsk.auth.subscription.quota;

import java.util.Map;

/**
 * Counts usage against the quotas of the user's plan, per billing period (the subscription's period, or the calendar
 * month for a user with no period end, such as the free plan).
 * <pre>{@code
 * if (!quotas.consume(userId, "api-calls", 1).allowed()) return ResponseEntity.status(429).build();
 * }</pre>
 */
public interface QuotaService {

    /** Records {@code amount} of use, unless enforce mode refuses it because it would pass the limit. */
    QuotaResult consume(String userId, String key, long amount);

    /** Where the quota stands, without recording anything; {@code allowed} says whether one more use fits. */
    QuotaResult check(String userId, String key);

    /** Every quota of the user's plan, by key. */
    Map<String, QuotaResult> usage(String userId);
}
