package dev.tsk.auth.adapter.mongo.store;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.adapter.mongo.entity.MongoAuthState;
import dev.tsk.auth.core.model.AuthState;
import dev.tsk.auth.core.port.AuthStateStore;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.mongodb.core.MongoTemplate;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

/**
 * Mongo-backed AuthStateStore — the counterpart to JdbcAuthStateStore / RedisAuthStateStore, so a
 * Mongo-only deployment doesn't silently fall back to the in-memory store (which breaks
 * multi-instance login flows and loses state on restart).
 *
 * Production-safe: survives restarts, works across pods. Expired documents are purged by a TTL
 * index; reads also check expiry because the TTL monitor lags by up to ~60s.
 */
public class MongoAuthStateStore implements AuthStateStore {

    private static final Logger log = LoggerFactory.getLogger(MongoAuthStateStore.class);

    private final MongoTemplate mongo;
    private final ObjectMapper objectMapper;

    public MongoAuthStateStore(MongoTemplate mongo, ObjectMapper objectMapper) {
        this.mongo        = mongo;
        this.objectMapper = objectMapper;
        log.info("[tsk-auth] Using MongoDB auth state store.");
    }

    @Override
    public void put(String key, AuthState state, Duration ttl) {
        try {
            String json = objectMapper.writeValueAsString(state);
            // save() is a single atomic replace-by-_id — no delete+insert window like the JDBC store.
            mongo.save(new MongoAuthState(key, json, Instant.now().plus(ttl)));
        } catch (Exception e) {
            throw new IllegalStateException("[tsk-auth] Failed to write auth state to MongoDB", e);
        }
    }

    @Override
    public Optional<AuthState> get(String key) {
        try {
            MongoAuthState doc = mongo.findById(key, MongoAuthState.class);
            if (doc == null) return Optional.empty();
            if (doc.getExpiresAt() != null && doc.getExpiresAt().isBefore(Instant.now())) {
                return Optional.empty();
            }
            return Optional.of(objectMapper.readValue(doc.getValue(), AuthState.class));
        } catch (Exception e) {
            log.warn("[tsk-auth] Failed to read auth state from MongoDB for key {}: {}", key, e.getMessage());
            return Optional.empty();
        }
    }

    @Override
    public void delete(String key) {
        mongo.remove(org.springframework.data.mongodb.core.query.Query.query(
                org.springframework.data.mongodb.core.query.Criteria.where("key").is(key)), MongoAuthState.class);
    }
}
