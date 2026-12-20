package dev.tsk.email.outbox;

import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

/**
 * How long a stored message stays worth sending, by its type. A sign-in code that arrives after it expired only
 * confuses the reader, so such a message is given up on instead of being retried.
 */
public final class ExpiryPolicy {

    /** Messages never expire. */
    public static final ExpiryPolicy NEVER = new ExpiryPolicy(Map.of(), Duration.ZERO);

    /** Defaults that match tsk-auth's own links and codes; anything else gets a day. */
    public static Map<String, Duration> defaults() {
        return Map.of("OTP", Duration.ofMinutes(10), "MAGIC_LINK", Duration.ofMinutes(15),
                "PASSWORD_RESET", Duration.ofMinutes(15), "VERIFY_EMAIL", Duration.ofHours(1));
    }

    private final Map<String, Duration> byType = new HashMap<>();
    private final Duration fallback;

    /** @param fallback for types not listed; zero or less means they never expire */
    public ExpiryPolicy(Map<String, Duration> byType, Duration fallback) {
        byType.forEach((type, life) -> this.byType.put(type.toUpperCase(Locale.ROOT), life));
        this.fallback = fallback;
    }

    /** @return true when a message of this type created at {@code createdAt} should no longer be sent at {@code now} */
    public boolean expired(String type, Instant createdAt, Instant now) {
        Duration life = type == null ? fallback : byType.getOrDefault(type.toUpperCase(Locale.ROOT), fallback);
        return life != null && life.isPositive() && createdAt != null && !now.isBefore(createdAt.plus(life));
    }
}
