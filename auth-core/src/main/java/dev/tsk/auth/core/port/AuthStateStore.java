package dev.tsk.auth.core.port;

import dev.tsk.auth.core.model.AuthState;

import java.time.Duration;
import java.util.Optional;

/**
 * Port for ephemeral auth state (OTP codes, pending auth flows, magic link tokens).
 *
 * Implementations:
 *   - Redis  → RedisAuthStateStore   (recommended for production / multi-instance)
 *   - JDBC   → JdbcAuthStateStore    (fallback when Redis is unavailable)
 *   - Memory → InMemoryAuthStateStore (dev only — single instance, no restart survival)
 *
 * The module picks the implementation automatically based on classpath.
 * OTP/MagicLink/QR providers will FAIL FAST at startup if only InMemory is available.
 */
public interface AuthStateStore {

    void put(String key, AuthState state, Duration ttl);

    Optional<AuthState> get(String key);

    void delete(String key);
}
