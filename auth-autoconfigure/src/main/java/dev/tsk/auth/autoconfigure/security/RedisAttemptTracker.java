package dev.tsk.auth.autoconfigure.security;

import dev.tsk.auth.core.port.AttemptTracker;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.redis.core.StringRedisTemplate;

import java.time.Duration;

/**
 * Redis-backed AttemptTracker — for multi-instance / multi-pod deployments.
 *
 * Uses two Redis keys per attempt-key to keep operations atomic and TTL-clean:
 *
 *   tsk:auth:count:{key}  — integer failure counter.
 *                           TTL = countWindow (sliding — resets on each failure).
 *   tsk:auth:lock:{key}   — lockout marker ("1").
 *                           TTL = lockoutDuration (fixed — set when count >= maxAttempts).
 *
 * ─────────────────────────────────────────────────────────────────────────────
 * NOT INSTANTIATED BY DEFAULT.
 *
 * For dev/single-instance use InMemoryAttemptTracker (auto-registered).
 * When you're ready for multi-instance, add this bean to your app config:
 *
 *   @Configuration
 *   public class AuthConfig {
 *
 *       @Bean
 *       AttemptTracker attemptTracker(StringRedisTemplate redis) {
 *           return new RedisAttemptTracker(
 *               redis,
 *               10,                       // maxAttempts before lockout
 *               Duration.ofMinutes(15),   // lockoutDuration
 *               Duration.ofMinutes(30)    // countWindow  — how long failures accumulate
 *           );
 *       }
 *   }
 *
 * The @ConditionalOnMissingBean(AttemptTracker.class) in AuthAutoConfiguration
 * will automatically back off from InMemoryAttemptTracker once this bean exists.
 * ─────────────────────────────────────────────────────────────────────────────
 *
 * Failure behaviour:
 *   isLocked()      — Redis down → fails open (returns false, auth proceeds).
 *                     Availability is preferred over a full outage; the lockout
 *                     state is re-established on the next successful Redis contact.
 *   recordFailure() — Redis down → logged, silently ignored. Never blocks auth.
 *   recordSuccess() — Redis down → logged, silently ignored. Stale counts expire
 *                     naturally via TTL (countWindow).
 */
public class RedisAttemptTracker implements AttemptTracker {

    private static final Logger log = LoggerFactory.getLogger(RedisAttemptTracker.class);

    private static final String COUNT_PREFIX = "tsk:auth:count:";
    private static final String LOCK_PREFIX  = "tsk:auth:lock:";

    private final StringRedisTemplate redis;
    private final int      maxAttempts;
    private final Duration lockoutDuration;
    /**
     * How long the failure counter lives in Redis before auto-expiring.
     * Sliding — each new failure resets the TTL, so a persistent attacker
     * never gets a "free reset" just by waiting between bursts.
     *
     * Set this to at least 2× the lockoutDuration so a locked entry's counter
     * doesn't vanish before the lock itself expires.
     */
    private final Duration countWindow;

    public RedisAttemptTracker(StringRedisTemplate redis,
                               int maxAttempts,
                               Duration lockoutDuration,
                               Duration countWindow) {
        this.redis           = redis;
        this.maxAttempts     = maxAttempts;
        this.lockoutDuration = lockoutDuration;
        this.countWindow     = countWindow;
    }

    // ── AttemptTracker port ───────────────────────────────────────────────────

    /**
     * Returns true if the lockout key exists in Redis (TTL not yet expired).
     * Fails open on Redis errors — a temporary Redis outage will not lock out
     * all users. The trade-off is accepted: brief Redis blips allow extra attempts.
     */
    @Override
    public boolean isLocked(String key) {
        try {
            return Boolean.TRUE.equals(redis.hasKey(LOCK_PREFIX + key));
        } catch (Exception e) {
            log.error("[tsk-auth] RedisAttemptTracker.isLocked failed for key='{}' — failing open: {}",
                    key, e.getMessage());
            return false;  // fail open: Redis blip must not lock out legitimate users
        }
    }

    /**
     * Increments the failure counter atomically via INCR.
     * On each call the counter TTL is refreshed (sliding window).
     * When the count reaches maxAttempts a separate lock key is written with
     * lockoutDuration TTL — the two TTLs are intentionally independent so that
     * the counter can outlive the lock (prevents immediate re-lockout after unlock).
     */
    @Override
    public void recordFailure(String key) {
        try {
            String countKey = COUNT_PREFIX + key;
            String lockKey  = LOCK_PREFIX  + key;

            // INCR is atomic — safe for concurrent requests from multiple pods
            Long count = redis.opsForValue().increment(countKey);

            // Slide the counter TTL on every failure
            redis.expire(countKey, countWindow);

            if (count != null && count >= maxAttempts) {
                // SET NX so concurrent pods don't race to extend an existing lockout
                Boolean wasAbsent = redis.opsForValue()
                        .setIfAbsent(lockKey, "1", lockoutDuration);
                if (Boolean.TRUE.equals(wasAbsent)) {
                    log.warn("[tsk-auth] Attempt key '{}' locked for {} after {} consecutive failures",
                            key, lockoutDuration, count);
                }
            }
        } catch (Exception e) {
            // Redis failure must never block the auth path — log and move on
            log.error("[tsk-auth] RedisAttemptTracker.recordFailure failed for key='{}': {}",
                    key, e.getMessage());
        }
    }

    /**
     * Clears both the counter and the lockout key on a successful auth.
     * Stale keys expire naturally via TTL even if Redis is briefly unavailable here.
     */
    @Override
    public void recordSuccess(String key) {
        try {
            redis.delete(COUNT_PREFIX + key);
            redis.delete(LOCK_PREFIX  + key);
        } catch (Exception e) {
            log.error("[tsk-auth] RedisAttemptTracker.recordSuccess failed for key='{}': {}",
                    key, e.getMessage());
        }
    }
}
