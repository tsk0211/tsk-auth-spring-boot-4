package dev.tsk.auth.autoconfigure;

import dev.tsk.auth.autoconfigure.security.ClientIpExtractor;
import dev.tsk.auth.autoconfigure.security.InMemoryAttemptTracker;
import dev.tsk.auth.autoconfigure.security.RedisAttemptTracker;
import dev.tsk.auth.autoconfigure.security.InMemoryRefreshTokenReuseDetector;
import dev.tsk.auth.core.port.*;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import java.time.Duration;

/** Part of {@link AuthAutoConfiguration}: Brute-force lockout, request rate limits, refresh-token reuse detection and client IP extraction. */
@Configuration(proxyBeanMethods = false)
class AuthLoginProtectionConfiguration {

    private static final org.slf4j.Logger log =
            org.slf4j.LoggerFactory.getLogger(AuthAutoConfiguration.class);

    // ── Brute-force protection (M-7/M-8) ─────────────────────────────────────────

    // An in-memory tracker is per-instance — in a multi-instance deployment an
    // attacker spread across N instances effectively gets max*N attempts, and a lockout on one
    // instance doesn't apply to the others. If a StringRedisTemplate is already in the
    // application context (typical for any multi-instance deployment using Redis for
    // caching/sessions elsewhere), prefer the distributed, Redis-backed tracker automatically.
    //
    // Kept in a nested @Configuration guarded by @ConditionalOnClass, same pattern as
    // AuthStateStoreAutoConfiguration.RedisConfig — this prevents Spring from introspecting
    // StringRedisTemplate (and throwing NoClassDefFoundError) when spring-data-redis is
    // entirely absent from the consuming app's classpath.
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "org.springframework.data.redis.core.StringRedisTemplate")
    static class RedisAttemptTrackerConfig {

        @Bean
        @ConditionalOnMissingBean(AttemptTracker.class)
        // Only with a StringRedisTemplate bean: with spring-data-redis on the classpath but no template, the in-memory
        // tracker below is used instead of failing start-up.
        @org.springframework.boot.autoconfigure.condition.ConditionalOnBean(type = "org.springframework.data.redis.core.StringRedisTemplate")
        public AttemptTracker redisAttemptTracker(
                org.springframework.data.redis.core.StringRedisTemplate redis, AuthProperties props) {
            int max = lockoutMaxAttempts(props);
            Duration lockout = lockoutDuration(props);
            log.info("[tsk-auth] StringRedisTemplate detected — using RedisAttemptTracker " +
                    "(distributed brute-force lockout: {} failures -> {} lockout).", max, lockout);
            return new RedisAttemptTracker(redis, max, lockout, lockout.multipliedBy(2));
        }
    }

    @Bean
    @ConditionalOnMissingBean(AttemptTracker.class)
    public AttemptTracker attemptTracker(AuthProperties props) {
        // Reached only when RedisAttemptTrackerConfig above didn't already satisfy this bean —
        // i.e. spring-data-redis is absent, or present with no StringRedisTemplate bean (the Redis bean above needs one).
        int max = lockoutMaxAttempts(props);
        Duration lockout = lockoutDuration(props);
        log.info("[tsk-auth] No StringRedisTemplate found — using InMemoryAttemptTracker " +
                "({} failures -> {} lockout). This is per-instance only: if you run more " +
                "than one instance of this application, lockout state will NOT be shared between " +
                "them. Provide a StringRedisTemplate bean, or override the AttemptTracker bean " +
                "directly, to get distributed lockout.", max, lockout);
        return new InMemoryAttemptTracker(max, lockout);
    }

    static int lockoutMaxAttempts(AuthProperties props) {
        int max = props.getSession().getLockoutMaxAttempts();
        if (max < 1) throw new IllegalStateException("tsk.auth.session.lockout-max-attempts must be at least 1");
        return max;
    }

    static Duration lockoutDuration(AuthProperties props) {
        Duration d = props.getSession().getLockoutDuration();
        if (d == null || d.isNegative() || d.isZero()) {
            throw new IllegalStateException("tsk.auth.session.lockout-duration must be positive");
        }
        return d;
    }

    // ── Request rate limiting (public endpoints) ──────────────────────────────────

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "org.springframework.data.redis.core.StringRedisTemplate")
    static class RedisRateLimiterConfig {

        @Bean
        @ConditionalOnMissingBean(dev.tsk.auth.core.port.RateLimiter.class)
        @org.springframework.boot.autoconfigure.condition.ConditionalOnBean(type = "org.springframework.data.redis.core.StringRedisTemplate")
        public dev.tsk.auth.core.port.RateLimiter redisRateLimiter(
                org.springframework.data.redis.core.StringRedisTemplate redis) {
            log.info("[tsk-auth] StringRedisTemplate detected — using RedisRateLimiter (limits shared across instances).");
            return new dev.tsk.auth.autoconfigure.security.RedisRateLimiter(redis);
        }
    }

    @Bean
    @ConditionalOnMissingBean(dev.tsk.auth.core.port.RateLimiter.class)
    public dev.tsk.auth.core.port.RateLimiter rateLimiter() {
        log.info("[tsk-auth] No StringRedisTemplate found — using InMemoryRateLimiter (per instance: with more than one "
                + "instance a caller gets up to N times the limit). Provide a StringRedisTemplate bean, or your own "
                + "RateLimiter bean, for a shared limit.");
        return new dev.tsk.auth.autoconfigure.security.InMemoryRateLimiter();
    }

    // ── Refresh-token reuse detection ─────────────────────────────────────────────

    @Bean
    @ConditionalOnMissingBean(RefreshTokenReuseDetector.class)
    public RefreshTokenReuseDetector refreshTokenReuseDetector(AuthProperties props, SessionStore sessionStore,
                                                               org.springframework.beans.factory.BeanFactory beans) {
        String mode = props.getSession().getReuseDetection() == null ? "auto"
                : props.getSession().getReuseDetection().trim().toLowerCase(java.util.Locale.ROOT);
        boolean redisPresent = org.springframework.util.ClassUtils.isPresent(
                "org.springframework.data.redis.core.StringRedisTemplate", getClass().getClassLoader());
        java.time.Duration grace = refreshReuseGrace(props);
        switch (mode) {
            case "db":
                log.info("[tsk-auth] Refresh-token reuse detection: database (on the session row).");
                return new dev.tsk.auth.autoconfigure.security.SessionStoreRefreshTokenReuseDetector(sessionStore, grace);
            case "redis": {
                RefreshTokenReuseDetector redis = redisPresent ? RedisReuseDetectors.create(beans, props) : null;
                if (redis == null) {
                    throw new IllegalStateException("[tsk-auth] tsk.auth.session.reuse-detection=redis needs spring-data-redis "
                            + "and a StringRedisTemplate bean.");
                }
                log.info("[tsk-auth] Refresh-token reuse detection: Redis.");
                return redis;
            }
            case "memory":
                log.info("[tsk-auth] Refresh-token reuse detection: memory (per instance, lost on restart).");
                return new InMemoryRefreshTokenReuseDetector(grace);
            case "auto": {
                RefreshTokenReuseDetector redis = redisPresent ? RedisReuseDetectors.create(beans, props) : null;
                if (redis != null) {
                    log.info("[tsk-auth] StringRedisTemplate detected - refresh-token reuse detection uses Redis.");
                    return redis;
                }
                log.warn("[tsk-auth] Refresh-token reuse detection is in MEMORY: per instance and lost on restart. With more "
                        + "than one instance, or across a restart, a stolen refresh token that was already used goes "
                        + "unnoticed. Set tsk.auth.session.reuse-detection=db (needs nothing extra) or provide a "
                        + "StringRedisTemplate.");
                return new InMemoryRefreshTokenReuseDetector(grace);
            }
            default:
                throw new IllegalStateException("[tsk-auth] tsk.auth.session.reuse-detection must be auto, memory, redis or db, not '"
                        + props.getSession().getReuseDetection() + "'.");
        }
    }

    /** The grace window, refused at startup when negative so a typo cannot quietly mean "no grace". */
    static java.time.Duration refreshReuseGrace(AuthProperties props) {
        java.time.Duration grace = props.getSession().getRefreshReuseGrace();
        if (grace == null) return java.time.Duration.ZERO;
        if (grace.isNegative()) {
            throw new IllegalStateException("[tsk-auth] tsk.auth.session.refresh-reuse-grace cannot be negative (use 0 to switch it off).");
        }
        if (grace.compareTo(java.time.Duration.ofMinutes(1)) > 0) {
            log.warn("[tsk-auth] tsk.auth.session.refresh-reuse-grace is {}: a stolen refresh token used within that time "
                    + "after the real user's refresh is not noticed. A few seconds is enough for concurrent and retried refreshes.",
                    grace);
        }
        return grace;
    }

    /** Kept apart so StringRedisTemplate is only loaded when spring-data-redis is on the classpath. */
    static final class RedisReuseDetectors {
        private RedisReuseDetectors() {}

        static RefreshTokenReuseDetector create(org.springframework.beans.factory.BeanFactory beans, AuthProperties props) {
            org.springframework.data.redis.core.StringRedisTemplate redis =
                    beans.getBeanProvider(org.springframework.data.redis.core.StringRedisTemplate.class).getIfAvailable();
            return redis == null ? null
                    : new dev.tsk.auth.autoconfigure.security.RedisRefreshTokenReuseDetector(redis,
                            java.time.Duration.ofMillis(props.getJwt().getRefreshExpiryMs()).plusDays(1),
                            refreshReuseGrace(props));
        }
    }

    // ── Client IP extraction (proxy-aware) ────────────────────────────────────────

    @Bean
    @ConditionalOnMissingBean(ClientIpExtractor.class)
    public ClientIpExtractor clientIpExtractor(AuthProperties props) {
        AuthProperties.ClientIp cfg = props.getClientIp();
        return new ClientIpExtractor(
                cfg.isTrustProxy(),
                cfg.getTrustedHeader(),
                cfg.getTrustedProxyCidrs()
        );
    }

    /** Fails startup if a setting for a parked, unimplemented login method is switched on — see the class Javadoc. */
    @Bean
    public static UnimplementedSettingsGuard unimplementedSettingsGuard(org.springframework.core.env.Environment env) {
        return new UnimplementedSettingsGuard(env);
    }
}
