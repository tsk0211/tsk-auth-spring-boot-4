package dev.tsk.auth.autoconfigure.security;

import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.core.port.VerifiedEmailGate;

import java.time.Clock;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Applies the strict-mode {@link VerifiedEmailPolicy} to API-key requests by looking the key owner up. The lookup is cached
 * for a short time so an API key used in a loop does not cost a query per call; a user who has just verified is let through
 * within {@link #CACHE_MILLIS}. When strict mode is off nothing is looked up at all.
 */
public final class UserVerifiedEmailGate implements VerifiedEmailGate {

    static final long CACHE_MILLIS = 30_000;

    private record Entry(boolean verified, long loadedAt) {}

    private final VerifiedEmailPolicy policy;
    private final UserStore users;
    private final Clock clock;
    private final ConcurrentHashMap<String, Entry> cache = new ConcurrentHashMap<>();

    public UserVerifiedEmailGate(VerifiedEmailPolicy policy, UserStore users, Clock clock) {
        this.policy = policy;
        this.users = users;
        this.clock = clock;
    }

    @Override
    public boolean blocks(String userId, String method, String path) {
        if (!policy.required() || userId == null) return false;
        long now = clock.millis();
        Entry cached = cache.get(userId);
        if (cached == null || now - cached.loadedAt() >= CACHE_MILLIS) {
            cached = new Entry(users.findById(userId).map(u -> u.isEmailVerified()).orElse(true), now);   // unknown owner: not this gate's call
            cache.put(userId, cached);
        }
        return policy.blocks(method, path, Map.of("email_verified", cached.verified()));
    }
}
