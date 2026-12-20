package dev.tsk.auth.cache;

import dev.tsk.auth.core.authz.rbac.Permission;
import dev.tsk.auth.core.authz.rbac.RolePermissionPort;
import dev.tsk.auth.core.authz.rebac.RelationshipPort;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;

import java.time.Duration;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** With Redis present the authorization ports are wrapped in caches, unless caching is switched off. */
class CacheWiringTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(AuthCacheAutoConfiguration.class))
            .withBean(StringRedisTemplate.class, () -> mock(StringRedisTemplate.class))
            .withBean("roles", RolePermissionPort.class, () -> mock(RolePermissionPort.class))
            .withBean("relationships", RelationshipPort.class, () -> mock(RelationshipPort.class));

    @Test
    void bothPortsAreCachedWithTheConfiguredTtl() {
        runner.withPropertyValues("tsk.auth.cache.ttl=45s").run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx.getBean(RolePermissionPort.class)).isInstanceOf(RedisRolePermissionCache.class);
            assertThat(ctx.getBean(RelationshipPort.class)).isInstanceOf(RedisRelationshipCache.class);
            assertThat(ctx.getBean(AuthCacheAutoConfiguration.AuthCacheProperties.class).getTtl()).isEqualTo(Duration.ofSeconds(45));
        });
    }

    @Test
    void switchedOffTheOriginalPortsStay() {
        runner.withPropertyValues("tsk.auth.cache.enabled=false").run(ctx -> {
            assertThat(ctx).doesNotHaveBean(RedisRolePermissionCache.class).doesNotHaveBean(RedisRelationshipCache.class);
        });
    }

    @Test
    void theOutboxCanBeKeptInRedis() {
        runner.withPropertyValues("tsk.email.outbox.store=redis")
                .run(ctx -> assertThat(ctx).hasSingleBean(RedisEmailOutboxStore.class));
    }

    @Test
    @SuppressWarnings("unchecked")
    void roleListsAreNotCachedAndDefiningARoleClearsItsEntry() {
        RolePermissionPort delegate = mock(RolePermissionPort.class);
        StringRedisTemplate redis = mock(StringRedisTemplate.class);
        ValueOperations<String, String> values = mock(ValueOperations.class);
        when(redis.opsForValue()).thenReturn(values);
        when(values.get(anyString())).thenReturn("");
        RedisRolePermissionCache cache = new RedisRolePermissionCache(delegate, redis);

        assertThat(cache.permissionsForRole("viewer")).as("an empty cached entry").isEmpty();
        cache.allRoles();
        cache.allPermissions();
        cache.defineRole("auditor");
        verify(delegate).allRoles();
        verify(delegate).allPermissions();
        verify(delegate).defineRole("auditor");
        verify(redis).delete("tsk:auth:rolePerms:auditor");

        when(values.get(anyString())).thenReturn("doc:read,,doc:write");
        assertThat(cache.permissionsForRole("viewer")).containsExactly(Permission.parse("doc:read"), Permission.parse("doc:write"));
        assertThat(Set.of()).isEmpty();
    }
}
