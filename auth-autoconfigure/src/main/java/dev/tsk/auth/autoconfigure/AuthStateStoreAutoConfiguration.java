package dev.tsk.auth.autoconfigure;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.autoconfigure.store.InMemoryAuthStateStore;
import dev.tsk.auth.autoconfigure.store.JdbcAuthStateStore;
import dev.tsk.auth.core.port.AuthStateStore;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.JdbcTemplate;

/**
 * Picks the AuthStateStore implementation based on what is on the classpath.
 *
 * Priority: Redis > JDBC > In-Memory
 *
 * Redis  — add spring-boot-starter-data-redis; a StringRedisTemplate bean must be present.
 * JDBC   — add spring-boot-starter-jdbc (or data-jpa). Requires the auth_state table.
 * Memory — dev/test only; does not survive restarts; multi-instance flows will break.
 *
 * Override by providing your own @Bean AuthStateStore.
 *
 * Design note: The Redis configuration is isolated in a separate inner @Configuration class
 * guarded by @ConditionalOnClass. This prevents Spring from introspecting
 * StringRedisTemplate when spring-data-redis is absent — which would otherwise cause a
 * NoClassDefFoundError during condition evaluation.
 *
 * Plain @Configuration (not @AutoConfiguration) because this is @Import-ed by
 * AuthAutoConfiguration — Spring Boot 3.5.x does not support @Import-ing
 * @AutoConfiguration classes.
 */
@Configuration(proxyBeanMethods = false)
public class AuthStateStoreAutoConfiguration {

    // ── Redis (highest priority) ──────────────────────────────────────────────
    //
    // Kept in a nested @Configuration so Spring only introspects this class —
    // and loads StringRedisTemplate — when data-redis is actually on the classpath.

    // @Order: nested configurations are not processed in source order, and JDBC was processed first, so an application
    // with both Redis and JDBC got the JDBC store despite the documented Redis > JDBC priority.
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "org.springframework.data.redis.core.StringRedisTemplate")
    @org.springframework.core.annotation.Order(1)
    static class RedisConfig {

        @Bean
        @ConditionalOnMissingBean(AuthStateStore.class)
        // Only with a StringRedisTemplate bean (named by type, so the class is not loaded when Redis is absent); with
        // spring-data-redis on the classpath but no template, the JDBC or in-memory store below is used.
        @org.springframework.boot.autoconfigure.condition.ConditionalOnBean(type = "org.springframework.data.redis.core.StringRedisTemplate")
        public AuthStateStore redisAuthStateStore(ObjectMapper objectMapper,
                org.springframework.data.redis.core.StringRedisTemplate redisTemplate) {
            return new dev.tsk.auth.autoconfigure.store.RedisAuthStateStore(redisTemplate, objectMapper);
        }
    }

    // ── JDBC (second priority) ────────────────────────────────────────────────
    //
    // Nested @Configuration so Spring never introspects JdbcTemplate from the
    // method signature unless spring-jdbc is actually on the classpath.
    // Same pattern as RedisConfig above — prevents NoClassDefFoundError during
    // bean type resolution when the optional dep is absent.

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "org.springframework.jdbc.core.JdbcTemplate")
    @org.springframework.core.annotation.Order(2)
    static class JdbcConfig {

        @Bean
        @ConditionalOnMissingBean(AuthStateStore.class)
        public AuthStateStore jdbcAuthStateStore(JdbcTemplate jdbcTemplate,
                                                 ObjectMapper objectMapper) {
            return new JdbcAuthStateStore(jdbcTemplate, objectMapper);
        }
    }

    // ── In-Memory (last resort — dev/test only) ───────────────────────────────

    @Bean
    @ConditionalOnMissingBean(AuthStateStore.class)
    public AuthStateStore inMemoryAuthStateStore() {
        return new InMemoryAuthStateStore();
    }
}
