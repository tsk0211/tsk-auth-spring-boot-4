package dev.tsk.auth.autoconfigure.security;

import dev.tsk.auth.core.port.TokenCutoffStore;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Clock;
import java.time.Instant;
import java.util.Date;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Voids a user's already-issued access tokens on demand. {@link #revokeAllTokens} records "now" as the user's cutoff;
 * from then on {@link #isVoid} refuses any access token whose issued-at is at or before it, so the user must sign in
 * again. Used when something makes every live token untrustworthy, such as an email change.
 *
 * Reads are cached for a few seconds per user, so the filter does not hit the store on every request. The revoking
 * instance sees its own revocation at once; other instances catch up within {@link #CACHE_MILLIS}.
 *
 * With no store this is a no-op ({@link #off()}): revoking sessions then still stops refresh, and a live access token
 * simply runs out. Token issued-at has one-second resolution, so a token issued in the same second as the cutoff is
 * also void; signing in again takes longer than that in practice.
 */
public final class TokenCutoffPolicy {

    private static final Logger log = LoggerFactory.getLogger(TokenCutoffPolicy.class);
    static final long CACHE_MILLIS = 5_000;

    private record Entry(Instant cutoff, long loadedAt) {}

    private final TokenCutoffStore store;
    private final Clock clock;
    private final ConcurrentHashMap<String, Entry> cache = new ConcurrentHashMap<>();

    public TokenCutoffPolicy(TokenCutoffStore store, Clock clock) {
        this.store = store;
        this.clock = clock;
    }

    public static TokenCutoffPolicy off() {
        return new TokenCutoffPolicy(null, Clock.systemUTC());
    }

    public boolean isActive() {
        return store != null;
    }

    /** @param issuedAtClaim the token's {@code iat} claim (Date, Instant or epoch seconds); null counts as "before" */
    public boolean isVoid(String userId, Object issuedAtClaim) {
        if (store == null || userId == null) return false;
        Instant cutoff = cutoffOf(userId);
        if (cutoff == null) return false;
        Long iat = issuedAtSeconds(issuedAtClaim);
        return iat == null || iat <= cutoff.getEpochSecond();
    }

    /** Voids every access token issued to the user up to now. */
    public void revokeAllTokens(String userId) {
        if (store == null || userId == null) return;
        Instant now = clock.instant();
        store.setCutoff(userId, now);
        cache.put(userId, new Entry(now, clock.millis()));
    }

    private Instant cutoffOf(String userId) {
        long now = clock.millis();
        Entry cached = cache.get(userId);
        if (cached != null && now - cached.loadedAt() < CACHE_MILLIS) return cached.cutoff();
        try {
            Optional<Instant> found = store.findCutoff(userId);
            cache.put(userId, new Entry(found.orElse(null), now));
            return found.orElse(null);
        } catch (RuntimeException e) {
            // Availability over a missed revocation while the store is down: the rest of the request needs it too.
            log.warn("[tsk-auth] Token cutoff lookup failed ({}); not applying it to this request.", e.getClass().getSimpleName());
            return cached != null ? cached.cutoff() : null;
        }
    }

    private static Long issuedAtSeconds(Object claim) {
        if (claim instanceof Date d) return d.toInstant().getEpochSecond();
        if (claim instanceof Instant i) return i.getEpochSecond();
        if (claim instanceof Number n) return n.longValue();
        return null;
    }
}
