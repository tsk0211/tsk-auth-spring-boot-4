package dev.tsk.auth.autoconfigure.store;

import dev.tsk.auth.core.model.AuthState;
import dev.tsk.auth.core.port.AuthStateStore;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * In-memory AuthStateStore. Dev and test use only.
 *
 * WARNING: Does not survive restarts. Does not work across multiple instances.
 * OTP / MagicLink / QR providers will REFUSE to start if this is the only store.
 *
 * Expiry is checked on read, and expired entries are swept out every {@value #SWEEP_EVERY} writes, so states that
 * are started and never finished (an abandoned or scripted login) cannot pile up. The store also holds at most
 * {@code maxEntries} states: when it is full even after a sweep, a new login is refused rather than letting memory
 * grow without bound.
 */
public class InMemoryAuthStateStore implements AuthStateStore {

    private static final Logger log = LoggerFactory.getLogger(InMemoryAuthStateStore.class);

    /** Default ceiling: far above any real dev or test load, far below what would exhaust a heap. */
    public static final int DEFAULT_MAX_ENTRIES = 100_000;
    static final int SWEEP_EVERY = 1_000;

    private final ConcurrentHashMap<String, ExpiringEntry> store = new ConcurrentHashMap<>();
    private final AtomicLong writes = new AtomicLong();
    private final int maxEntries;

    public InMemoryAuthStateStore() {
        this(DEFAULT_MAX_ENTRIES);
    }

    public InMemoryAuthStateStore(int maxEntries) {
        if (maxEntries < 1) throw new IllegalArgumentException("maxEntries must be at least 1");
        this.maxEntries = maxEntries;
        log.warn("⚠️  [tsk-auth] Using IN-MEMORY auth state store. " +
                 "OTP/MagicLink providers will refuse to start. " +
                 "Add spring-boot-starter-data-redis or configure tsk.auth.state-store=jdbc for production.");
    }

    @Override
    public void put(String key, AuthState state, Duration ttl) {
        if (writes.incrementAndGet() % SWEEP_EVERY == 0) {
            purgeExpired();
        }
        if (store.size() >= maxEntries && !store.containsKey(key)) {
            purgeExpired();
            if (store.size() >= maxEntries) {
                log.warn("[tsk-auth] In-memory auth state store is full ({} entries); refusing a new login state.", maxEntries);
                throw new IllegalStateException("Too many sign-ins in progress. Try again shortly.");
            }
        }
        store.put(key, new ExpiringEntry(state, Instant.now().plus(ttl)));
    }

    /** Removes every expired entry. Returns how many were removed. */
    public int purgeExpired() {
        int before = store.size();
        store.values().removeIf(ExpiringEntry::isExpired);
        return Math.max(0, before - store.size());
    }

    int size() {
        return store.size();
    }

    @Override
    public Optional<AuthState> get(String key) {
        ExpiringEntry entry = store.get(key);
        if (entry == null)           return Optional.empty();
        if (entry.isExpired()) {
            store.remove(key);
            return Optional.empty();
        }
        return Optional.of(entry.state());
    }

    @Override
    public void delete(String key) {
        store.remove(key);
    }

    private record ExpiringEntry(AuthState state, Instant expiresAt) {
        boolean isExpired() { return Instant.now().isAfter(expiresAt); }
    }
}
