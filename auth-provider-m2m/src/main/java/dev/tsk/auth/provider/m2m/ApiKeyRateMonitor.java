package dev.tsk.auth.provider.m2m;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.OptionalInt;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Counts API-key calls per minute and says when one key is making unusually many.
 *
 * A key that suddenly makes thousands of calls a minute is either a legitimate burst or a leaked key in
 * someone else's hands; the owner is the only one who can tell, so crossing the threshold raises an
 * {@code API_KEY_RATE_ANOMALY} event ("is this you?"). It is a <i>signal</i>, not a limiter — it never
 * blocks a request.
 *
 * <ul>
 *   <li>Fixed one-minute windows; the alert fires on the call that makes the count exceed the threshold.</li>
 *   <li>At most one alert per key per cooldown (default 10 minutes), so a sustained flood is one alert, not
 *       one per minute.</li>
 *   <li>Counts are per application instance (in memory). Behind N instances a key must exceed the threshold
 *       on a single instance; set the threshold with that in mind.</li>
 *   <li>A threshold of 0 or less disables monitoring.</li>
 * </ul>
 */
public class ApiKeyRateMonitor {

    public static final int DEFAULT_THRESHOLD = 1000;
    public static final Duration DEFAULT_COOLDOWN = Duration.ofMinutes(10);
    private static final int EVICTION_SIZE = 10_000;

    private final int threshold;
    private final Duration cooldown;
    private final Clock clock;
    private final ConcurrentHashMap<String, State> states = new ConcurrentHashMap<>();

    public ApiKeyRateMonitor(int threshold, Duration cooldown, Clock clock) {
        this.threshold = threshold;
        this.cooldown = cooldown;
        this.clock = clock;
    }

    public ApiKeyRateMonitor() {
        this(DEFAULT_THRESHOLD, DEFAULT_COOLDOWN, Clock.systemUTC());
    }

    /**
     * Records one call for the key.
     *
     * @return the call count of the current minute if this call should raise an alert, otherwise empty
     */
    public OptionalInt recordCall(String keyId) {
        if (threshold <= 0 || keyId == null) return OptionalInt.empty();
        Instant now = clock.instant();
        if (states.size() > EVICTION_SIZE) evict(now);
        return states.computeIfAbsent(keyId, k -> new State()).hit(now.getEpochSecond() / 60, now, threshold, cooldown);
    }

    private void evict(Instant now) {
        long minute = now.getEpochSecond() / 60;
        states.entrySet().removeIf(e -> e.getValue().isIdle(minute, now, cooldown));
    }

    private static final class State {
        private long minute = Long.MIN_VALUE;
        private int count;
        private Instant lastAlert;

        synchronized OptionalInt hit(long currentMinute, Instant now, int threshold, Duration cooldown) {
            if (currentMinute != minute) {
                minute = currentMinute;
                count = 0;
            }
            count++;
            if (count > threshold && (lastAlert == null || !now.isBefore(lastAlert.plus(cooldown)))) {
                lastAlert = now;
                return OptionalInt.of(count);
            }
            return OptionalInt.empty();
        }

        synchronized boolean isIdle(long currentMinute, Instant now, Duration cooldown) {
            return currentMinute - minute > 1 && (lastAlert == null || !now.isBefore(lastAlert.plus(cooldown)));
        }
    }
}
