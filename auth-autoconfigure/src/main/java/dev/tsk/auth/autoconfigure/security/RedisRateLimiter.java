package dev.tsk.auth.autoconfigure.security;

import dev.tsk.auth.core.port.RateLimiter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.data.redis.core.script.RedisScript;

import java.time.Duration;
import java.util.List;

/**
 * Fixed-window limiter shared through Redis, so the limit holds across instances.
 *
 * The count and its expiry are set by one Lua script, atomically: with a separate INCR and EXPIRE, a crash between the
 * two would leave a counter that never expires and blocks that caller for good.
 *
 * Fails open: if Redis cannot be reached the call is allowed and the problem is logged. A cache outage must not turn
 * a sign-up form into an outage; the limit protects against abuse, not against Redis being down.
 */
public class RedisRateLimiter implements RateLimiter {

    private static final Logger log = LoggerFactory.getLogger(RedisRateLimiter.class);
    private static final String PREFIX = "tsk:auth:rate:";

    @SuppressWarnings("rawtypes")
    private static final RedisScript<List> COUNT = new DefaultRedisScript<>(
            "local c = redis.call('INCR', KEYS[1])\n" +
            "if c == 1 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end\n" +
            "return {c, redis.call('TTL', KEYS[1])}", List.class);

    private final StringRedisTemplate redis;

    public RedisRateLimiter(StringRedisTemplate redis) {
        this.redis = redis;
    }

    @Override
    public Decision peek(String key, int limit, Duration window) {
        try {
            String value = redis.opsForValue().get(PREFIX + key);
            if (value == null || Long.parseLong(value) < limit) return Decision.allow();
            Long ttl = redis.getExpire(PREFIX + key);
            return Decision.deny(Duration.ofSeconds(ttl != null && ttl > 0 ? ttl : Math.max(1, window.toSeconds())));
        } catch (Exception e) {
            log.error("[tsk-auth] RedisRateLimiter.peek failed for key='{}' - failing open: {}", key, e.getMessage());
            return Decision.allow();
        }
    }

    @Override
    @SuppressWarnings("unchecked")
    public Decision tryAcquire(String key, int limit, Duration window) {
        try {
            long seconds = Math.max(1, window.toSeconds());
            List<Long> result = redis.execute(COUNT, List.of(PREFIX + key), String.valueOf(seconds));
            if (result == null || result.size() < 2) return Decision.allow();
            long count = result.get(0);
            long ttl = result.get(1);
            if (count <= limit) return Decision.allow();
            return Decision.deny(Duration.ofSeconds(ttl > 0 ? ttl : seconds));
        } catch (Exception e) {
            log.error("[tsk-auth] RedisRateLimiter failed for key='{}' — failing open: {}", key, e.getMessage());
            return Decision.allow();
        }
    }

    @Override
    public void reset(String key) {
        try {
            redis.delete(PREFIX + key);
        } catch (Exception e) {
            log.error("[tsk-auth] RedisRateLimiter.reset failed for key='{}': {}", key, e.getMessage());
        }
    }
}
