package dev.tsk.auth.autoconfigure.store;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.core.model.AuthState;
import dev.tsk.auth.core.port.AuthStateStore;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.annotation.Transactional;

import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * JDBC-backed AuthStateStore using the auth_state table (created by V5 migration).
 *
 * Expiry is stored as a column and checked on read. Expired rows are also deleted in one statement every
 * {@value #PURGE_EVERY} writes on each instance, so abandoned login states do not pile up in the table. A cleanup
 * failure is logged and never fails the login that triggered it. {@link #purgeExpired()} can also be called from a
 * scheduled job.
 *
 * Production-safe: survives restarts, works across multiple pods.
 * Preferred over Redis when a Redis cluster is not available.
 */
public class JdbcAuthStateStore implements AuthStateStore {

    private static final Logger log = LoggerFactory.getLogger(JdbcAuthStateStore.class);

    // DELETE + INSERT instead of UPSERT — portable across PostgreSQL, MySQL, and H2.
    private static final String DELETE_KEY = "DELETE FROM auth_state WHERE state_key = ?";
    private static final String INSERT     =
            "INSERT INTO auth_state (state_key, state_value, expires_at) VALUES (?, ?, ?)";

    private static final String SELECT =
            "SELECT state_value, expires_at FROM auth_state WHERE state_key = ?";

    private static final String DELETE =  "DELETE FROM auth_state WHERE state_key = ?";
    private static final String PURGE_EXPIRED = "DELETE FROM auth_state WHERE expires_at < ?";
    static final int PURGE_EVERY = 500;

    private final java.util.concurrent.atomic.AtomicLong writes = new java.util.concurrent.atomic.AtomicLong();

    private final JdbcTemplate  jdbc;
    private final ObjectMapper   objectMapper;

    public JdbcAuthStateStore(JdbcTemplate jdbc, ObjectMapper objectMapper) {
        this.jdbc         = jdbc;
        this.objectMapper = objectMapper;
        log.info("[tsk-auth] Using JDBC auth state store.");
    }

    /**
     * BUG-5 fix: delete + insert must be atomic — otherwise two concurrent callers for
     * the same key can both succeed on delete, then both attempt insert, and the second
     * throws a unique-constraint violation.  @Transactional (REQUIRED) wraps both
     * statements in one DB transaction.  DataSourceTransactionManager is auto-configured
     * by Spring Boot whenever spring-boot-starter-jdbc is on the classpath.
     */
    @Override
    @Transactional
    public void put(String key, AuthState state, Duration ttl) {
        try {
            String json       = objectMapper.writeValueAsString(state);
            Instant expiresAt = Instant.now().plus(ttl);
            jdbc.update(DELETE_KEY, key);
            jdbc.update(INSERT, key, json, Timestamp.from(expiresAt));
            if (writes.incrementAndGet() % PURGE_EVERY == 0) {
                purgeAfterCommit();
            }
        } catch (Exception e) {
            throw new IllegalStateException("[tsk-auth] Failed to write auth state to DB", e);
        }
    }

    @Override
    public Optional<AuthState> get(String key) {
        try {
            List<Optional<AuthState>> rows = jdbc.query(SELECT, (rs, __) -> {
                Timestamp expiresAt = rs.getTimestamp("expires_at");
                if (expiresAt != null && expiresAt.toInstant().isBefore(Instant.now())) {
                    return Optional.<AuthState>empty(); // expired row
                }
                try {
                    return Optional.of(objectMapper.readValue(rs.getString("state_value"), AuthState.class));
                } catch (Exception e) {
                    log.warn("[tsk-auth] Failed to deserialize auth state from DB: {}", e.getMessage());
                    return Optional.<AuthState>empty();
                }
            }, key);
            return rows.isEmpty() ? Optional.empty() : rows.get(0);
        } catch (Exception e) {
            log.warn("[tsk-auth] Failed to read auth state from DB for key {}: {}", key, e.getMessage());
            return Optional.empty();
        }
    }

    @Override
    @Transactional
    public void delete(String key) {
        jdbc.update(DELETE, key);
    }

    /** Deletes every expired row. Returns how many rows were removed. */
    public int purgeExpired() {
        return jdbc.update(PURGE_EXPIRED, Timestamp.from(Instant.now()));
    }

    /**
     * Runs the cleanup after this write commits, never inside it: on PostgreSQL a failed statement aborts the whole
     * transaction, so a cleanup error inside {@code put} would lose the login state it was written with.
     */
    private void purgeAfterCommit() {
        if (org.springframework.transaction.support.TransactionSynchronizationManager.isSynchronizationActive()) {
            org.springframework.transaction.support.TransactionSynchronizationManager.registerSynchronization(
                    new org.springframework.transaction.support.TransactionSynchronization() {
                        @Override public void afterCommit() { purgeQuietly(); }
                    });
        } else {
            purgeQuietly();
        }
    }

    private void purgeQuietly() {
        try {
            int removed = purgeExpired();
            if (removed > 0) log.debug("[tsk-auth] Removed {} expired auth_state rows", removed);
        } catch (RuntimeException e) {
            log.warn("[tsk-auth] Could not remove expired auth_state rows: {}", e.getMessage());
        }
    }
}
