package dev.tsk.auth.cache;

import dev.tsk.auth.core.authz.rbac.RolePermissionPort;
import dev.tsk.auth.core.authz.rebac.RelationshipPort;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.data.redis.core.StringRedisTemplate;

import java.time.Duration;

/**
 * Wraps whatever {@link RolePermissionPort}/{@link RelationshipPort} beans a persistence adapter
 * (e.g. auth-adapter-jpa) already registered with a short-TTL, write-invalidated Redis cache — see
 * {@link RedisRolePermissionCache}/{@link RedisRelationshipCache} for the invalidation contract.
 *
 * Purely additive and opt-in: not part of {@code auth-spring-boot-starter}'s default dependency
 * set (add {@code auth-cache} explicitly), and even when the module IS on the classpath, caching
 * only activates when a delegate port bean already exists ({@code @ConditionalOnBean}) and
 * {@code tsk.auth.cache.enabled} isn't set to {@code false}. This is an infrastructure/performance
 * toggle, not a security-bypass toggle — the pipeline shape itself (RBAC+ReBAC then ABAC, always
 * fail-closed) is unaffected either way; only how fast the two grant-rule lookups resolve changes.
 *
 * Runs after the persistence adapter's autoconfiguration by name (soft reference — no compile
 * dependency on auth-adapter-jpa) so the delegate beans are already registered as bean definitions
 * before this class's {@code @ConditionalOnBean} checks run.
 */
@AutoConfiguration(afterName = {
        "dev.tsk.auth.adapter.jpa.JpaAdapterAutoConfiguration",
        "dev.tsk.auth.adapter.mongo.MongoAdapterAutoConfiguration",
        // Spring Boot's Redis auto-configuration (Boot 3 and Boot 4 names), so the template check below can see it.
        "org.springframework.boot.autoconfigure.data.redis.RedisAutoConfiguration",
        "org.springframework.boot.data.redis.autoconfigure.DataRedisAutoConfiguration"
})
@ConditionalOnClass(StringRedisTemplate.class)
// Without a StringRedisTemplate bean the uncached ports stay in place instead of start-up failing.
@ConditionalOnBean(StringRedisTemplate.class)
@org.springframework.boot.context.properties.EnableConfigurationProperties(AuthCacheAutoConfiguration.AuthCacheProperties.class)
public class AuthCacheAutoConfiguration {

    @Bean
    @Primary
    @ConditionalOnBean(RolePermissionPort.class)
    @ConditionalOnProperty(prefix = "tsk.auth.cache", name = "enabled", havingValue = "true", matchIfMissing = true)
    public RolePermissionPort cachedRolePermissionPort(RolePermissionPort delegate, StringRedisTemplate redis,
                                                         AuthCacheProperties props) {
        return new RedisRolePermissionCache(delegate, redis, props.getTtl());
    }

    @Bean
    @Primary
    @ConditionalOnBean(RelationshipPort.class)
    @ConditionalOnProperty(prefix = "tsk.auth.cache", name = "enabled", havingValue = "true", matchIfMissing = true)
    public RelationshipPort cachedRelationshipPort(RelationshipPort delegate, StringRedisTemplate redis,
                                                     AuthCacheProperties props) {
        return new RedisRelationshipCache(delegate, redis, props.getTtl());
    }

    /**
     * The email outbox in Redis, when tsk-email is present and {@code tsk.email.outbox.store=redis}. Nested so nothing
     * here touches tsk-email classes when that optional library is absent.
     */
    @org.springframework.context.annotation.Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "dev.tsk.email.outbox.EmailOutboxStore")
    @ConditionalOnProperty(prefix = "tsk.email.outbox", name = "store", havingValue = "redis")
    static class EmailOutboxConfig {

        @Bean
        @org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean(dev.tsk.email.outbox.EmailOutboxStore.class)
        dev.tsk.email.outbox.EmailOutboxStore redisEmailOutboxStore(StringRedisTemplate redis) {
            return new RedisEmailOutboxStore(redis);
        }
    }

    /** {@code tsk.auth.cache.*} */
    @ConfigurationProperties(prefix = "tsk.auth.cache")
    public static class AuthCacheProperties {
        /** Bounded TTL for cached role-permission/relationship lookups. Default: 30s. */
        private Duration ttl = Duration.ofSeconds(30);

        public Duration getTtl() { return ttl; }
        public void setTtl(Duration ttl) { this.ttl = ttl; }
    }
}
