package dev.tsk.auth.cache;

import dev.tsk.auth.core.authz.rbac.Permission;
import dev.tsk.auth.core.authz.rbac.RolePermissionPort;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;

import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.*;

class RedisRolePermissionCacheTest {

    /** In-memory fake standing in for the real Redis-backed ops, so no Redis server is needed. */
    static class FakeValueOps {
        final Map<String, String> store = new HashMap<>();
    }

    private RolePermissionPort delegate;
    private StringRedisTemplate redis;
    private ValueOperations<String, String> valueOps;
    private FakeValueOps fake;
    private RedisRolePermissionCache cache;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        delegate = mock(RolePermissionPort.class);
        redis = mock(StringRedisTemplate.class);
        valueOps = mock(ValueOperations.class);
        fake = new FakeValueOps();
        when(redis.opsForValue()).thenReturn(valueOps);
        when(valueOps.get(anyString())).thenAnswer(inv -> fake.store.get(inv.getArgument(0)));
        doAnswer(inv -> { fake.store.put(inv.getArgument(0), inv.getArgument(1)); return null; })
                .when(valueOps).set(anyString(), anyString(), any(Duration.class));
        when(redis.delete(anyString())).thenAnswer(inv -> fake.store.remove((String) inv.getArgument(0)) != null);

        cache = new RedisRolePermissionCache(delegate, redis, Duration.ofSeconds(30));
    }

    @Test
    void firstCallMissesCache_thenPopulatesIt() {
        when(delegate.permissionsForRole("ADMIN")).thenReturn(Set.of(new Permission("identity", "user-read")));

        Set<Permission> first = cache.permissionsForRole("ADMIN");
        Set<Permission> second = cache.permissionsForRole("ADMIN");

        assertThat(first).containsExactly(new Permission("identity", "user-read"));
        assertThat(second).isEqualTo(first);
        verify(delegate, times(1)).permissionsForRole("ADMIN"); // second call served from cache
    }

    @Test
    void assign_writesThroughThenEvicts_nextReadMissesCacheAgain() {
        when(delegate.permissionsForRole("ADMIN"))
                .thenReturn(Set.of(new Permission("identity", "user-read")))
                .thenReturn(Set.of(new Permission("identity", "user-read"), new Permission("data", "write")));

        cache.permissionsForRole("ADMIN"); // populate cache with the first (stale-to-be) value

        cache.assign("ADMIN", new Permission("data", "write"));
        verify(delegate).assign("ADMIN", new Permission("data", "write"));

        Set<Permission> afterAssign = cache.permissionsForRole("ADMIN");
        assertThat(afterAssign).contains(new Permission("data", "write"));
        verify(delegate, times(2)).permissionsForRole("ADMIN"); // cache was evicted, delegate hit again
    }

    @Test
    void revoke_evictsCache() {
        when(delegate.permissionsForRole("ADMIN")).thenReturn(Set.of(new Permission("identity", "user-read")));
        cache.permissionsForRole("ADMIN");

        cache.revoke("ADMIN", new Permission("identity", "user-read"));

        cache.permissionsForRole("ADMIN");
        verify(delegate, times(2)).permissionsForRole("ADMIN");
    }
}
