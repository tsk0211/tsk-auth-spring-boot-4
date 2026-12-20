package dev.tsk.auth.autoconfigure.store;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.core.model.AuthState;
import dev.tsk.auth.core.port.AuthStateStore;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.redis.core.StringRedisTemplate;

import java.time.Duration;
import java.util.Optional;

/**
 * Redis-backed AuthStateStore.
 *
 * Keys are stored as "tsk:auth:state:{stateId}" with a TTL equal to the flow TTL.
 * TTL expiry is handled by Redis natively — no background cleanup thread needed.
 *
 * AuthState is serialized to JSON via Jackson (Spring Boot's auto-configured ObjectMapper
 * already handles Instant through JavaTimeModule).
 *
 * Production-safe: survives restarts, works across multiple pods.
 */
public class RedisAuthStateStore implements AuthStateStore {

    private static final Logger log = LoggerFactory.getLogger(RedisAuthStateStore.class);
    private static final String KEY_PREFIX = "tsk:auth:state:";

    private final StringRedisTemplate redis;
    private final ObjectMapper        objectMapper;

    public RedisAuthStateStore(StringRedisTemplate redis, ObjectMapper objectMapper) {
        this.redis        = redis;
        this.objectMapper = objectMapper;
        log.info("[tsk-auth] Using Redis auth state store.");
    }

    @Override
    public void put(String key, AuthState state, Duration ttl) {
        try {
            String json = objectMapper.writeValueAsString(state);
            redis.opsForValue().set(KEY_PREFIX + key, json, ttl);
        } catch (Exception e) {
            throw new IllegalStateException("[tsk-auth] Failed to write auth state to Redis", e);
        }
    }

    @Override
    public Optional<AuthState> get(String key) {
        try {
            String json = redis.opsForValue().get(KEY_PREFIX + key);
            if (json == null) return Optional.empty();
            return Optional.of(objectMapper.readValue(json, AuthState.class));
        } catch (Exception e) {
            log.warn("[tsk-auth] Failed to deserialize auth state from Redis for key {}: {}", key, e.getMessage());
            return Optional.empty();
        }
    }

    @Override
    public void delete(String key) {
        redis.delete(KEY_PREFIX + key);
    }
}
