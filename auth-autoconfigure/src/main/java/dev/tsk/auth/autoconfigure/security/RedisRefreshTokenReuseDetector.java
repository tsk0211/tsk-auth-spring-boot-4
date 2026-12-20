package dev.tsk.auth.autoconfigure.security;

import dev.tsk.auth.core.port.RefreshTokenReuseDetector;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.data.redis.core.script.RedisScript;

import java.time.Duration;
import java.util.Collections;

/**
 * Redis-backed RefreshTokenReuseDetector — for multi-instance / multi-domain deployments where
 * a single shared, atomic counter per session is needed across every instance.
 *
 * Uses one Redis key per session:
 *
 *   tsk:auth:refreshver:{sessionId}  — "next:advancedAtMs": the next expected token version and
 *                                      when it last moved, by the Redis server's own clock (one
 *                                      clock for every instance). TTL = keyTtl (self-cleaning;
 *                                      refreshed on every successful advance so an active
 *                                      session's key never expires mid-use). A bare integer left
 *                                      by an older version is still read; it only has no grace.
 *
 * One key per session, so the scripts work unchanged on Redis Cluster.
 *
 * The compare-and-advance is done via a single Lua script so the check-then-set is atomic even
 * under concurrent refresh calls hitting different instances at once — a plain GET-then-SET from
 * application code would have a race window a naive attacker replay could exploit.
 *
 * ─────────────────────────────────────────────────────────────────────────────
 * NOT INSTANTIATED BY DEFAULT.
 *
 * For dev/single-instance use InMemoryRefreshTokenReuseDetector (auto-registered).
 * When you're ready for multi-instance, add this bean to your app config:
 *
 *   @Configuration
 *   public class AuthConfig {
 *
 *       @Bean
 *       RefreshTokenReuseDetector refreshTokenReuseDetector(StringRedisTemplate redis) {
 *           return new RedisRefreshTokenReuseDetector(redis, Duration.ofDays(30), Duration.ofSeconds(10));
 *       }
 *   }
 *
 * The @ConditionalOnMissingBean(RefreshTokenReuseDetector.class) in AuthAutoConfiguration will
 * automatically back off from InMemoryRefreshTokenReuseDetector once this bean exists.
 * ─────────────────────────────────────────────────────────────────────────────
 *
 * Failure behaviour: Redis down → fails open (returns true, refresh proceeds without reuse
 * detection for that call). Same trade-off already accepted by RedisAttemptTracker in this
 * codebase — a Redis blip must not lock every user out of refreshing their session; it only
 * means theft detection is temporarily unavailable, not that sessions become unusable.
 */
public class RedisRefreshTokenReuseDetector implements RefreshTokenReuseDetector {

    private static final Logger log = LoggerFactory.getLogger(RedisRefreshTokenReuseDetector.class);

    private static final String KEY_PREFIX = "tsk:auth:refreshver:";

    /** Current time in milliseconds by the Redis server's clock. */
    private static final String NOW_MS =
            "local t = redis.call('TIME')\n" +
            "local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)\n";

    /** 1 = presented version was current and is now advanced; 0 = it was not (reuse). */
    static final RedisScript<Long> TRY_ADVANCE_SCRIPT = new DefaultRedisScript<>(
            "local v = redis.call('GET', KEYS[1])\n" +
            "local presented = tonumber(ARGV[1])\n" +
            "if v then\n" +
            "  local current = tonumber(string.match(v, '^(%-?%d+)'))\n" +
            "  if current ~= presented then return 0 end\n" +
            "end\n" +
            NOW_MS +
            "redis.call('SET', KEYS[1], string.format('%d:%d', presented + 1, now), 'EX', ARGV[2])\n" +
            "return 1\n",
            Long.class);

    /** 1 = the newest version is presented + 1 and it was issued no more than ARGV[2] ms ago. Read-only. */
    static final RedisScript<Long> RECENTLY_SUPERSEDED_SCRIPT = new DefaultRedisScript<>(
            "local v = redis.call('GET', KEYS[1])\n" +
            "if not v then return 0 end\n" +
            "local current, at = string.match(v, '^(%-?%d+):(%d+)$')\n" +
            "if not at then return 0 end\n" +
            "if tonumber(current) ~= tonumber(ARGV[1]) + 1 then return 0 end\n" +
            NOW_MS +
            "if now - tonumber(at) <= tonumber(ARGV[2]) then return 1 end\n" +
            "return 0\n",
            Long.class);

    private final StringRedisTemplate redis;
    /** How long an unused session's version key survives before self-cleaning. Should exceed
     *  the longest configured refresh-token lifetime so an active session's key never expires
     *  out from under it; refreshed on every successful advance. */
    private final Duration keyTtl;
    /** How long a just-replaced token may still be presented without counting as reuse; 0 = never. */
    private final Duration grace;

    public RedisRefreshTokenReuseDetector(StringRedisTemplate redis, Duration keyTtl) {
        this(redis, keyTtl, InMemoryRefreshTokenReuseDetector.DEFAULT_GRACE);
    }

    public RedisRefreshTokenReuseDetector(StringRedisTemplate redis, Duration keyTtl, Duration grace) {
        this.redis = redis;
        this.keyTtl = keyTtl;
        this.grace = grace == null || grace.isNegative() ? Duration.ZERO : grace;
    }

    @Override
    public boolean tryAdvance(String sessionId, long presentedVersion) {
        try {
            Long result = redis.execute(TRY_ADVANCE_SCRIPT,
                    Collections.singletonList(KEY_PREFIX + sessionId),
                    String.valueOf(presentedVersion), String.valueOf(keyTtl.toSeconds()));
            return result != null && result == 1L;
        } catch (Exception e) {
            log.error("[tsk-auth] RedisRefreshTokenReuseDetector.tryAdvance failed for session='{}' " +
                    "— failing open (reuse detection skipped for this call): {}",
                    sessionId, e.getMessage());
            return true;
        }
    }

    /**
     * A Redis error here answers false: this is only asked once Redis has already said the presented token was
     * replaced, so the session is treated as reused, as it would be with no grace window at all.
     */
    @Override
    public boolean isRecentlySuperseded(String sessionId, long presentedVersion) {
        if (grace.isZero()) return false;
        try {
            Long result = redis.execute(RECENTLY_SUPERSEDED_SCRIPT,
                    Collections.singletonList(KEY_PREFIX + sessionId),
                    String.valueOf(presentedVersion), String.valueOf(grace.toMillis()));
            return result != null && result == 1L;
        } catch (Exception e) {
            log.error("[tsk-auth] RedisRefreshTokenReuseDetector.isRecentlySuperseded failed for session='{}' " +
                    "— no grace for this call: {}", sessionId, e.getMessage());
            return false;
        }
    }

    @Override
    public void forget(String sessionId) {
        try {
            redis.delete(KEY_PREFIX + sessionId);
        } catch (Exception e) {
            log.error("[tsk-auth] RedisRefreshTokenReuseDetector.forget failed for session='{}': {}",
                    sessionId, e.getMessage());
        }
    }
}
