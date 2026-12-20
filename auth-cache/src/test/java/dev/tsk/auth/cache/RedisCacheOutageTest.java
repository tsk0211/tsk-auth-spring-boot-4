package dev.tsk.auth.cache;

import dev.tsk.auth.core.authz.rbac.Permission;
import dev.tsk.auth.core.authz.rbac.RolePermissionPort;
import dev.tsk.auth.core.authz.rebac.PrincipalRef;
import dev.tsk.auth.core.authz.rebac.Relationship;
import dev.tsk.auth.core.authz.rebac.RelationshipPort;
import dev.tsk.auth.core.authz.rebac.ResourceRef;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.RedisConnectionFailureException;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;

import java.time.Duration;
import java.time.Instant;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Redis is only a cache. When it is down the answer must still come from the database: the policy engine denies on any
 * error, so a cache that throws would refuse every protected request until Redis is back, and a grant that is already
 * saved must not turn into an error because the entry could not be evicted.
 */
class RedisCacheOutageTest {

    private StringRedisTemplate redis;
    private ValueOperations<String, String> ops;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        redis = mock(StringRedisTemplate.class);
        ops = mock(ValueOperations.class);
        when(redis.opsForValue()).thenReturn(ops);
        when(ops.get(anyString())).thenThrow(new RedisConnectionFailureException("down"));
        when(redis.delete(anyString())).thenThrow(new RedisConnectionFailureException("down"));
    }

    @Test
    void relationshipsComeFromTheDatabaseWhenRedisIsDown() {
        RelationshipPort delegate = mock(RelationshipPort.class);
        PrincipalRef user = PrincipalRef.user("u1");
        Relationship owner = new Relationship("r1", user, ResourceRef.global(), "OWNER", Instant.now(), "test");
        when(delegate.findBySubjectAndResource(user, ResourceRef.global())).thenReturn(Set.of(owner));
        RedisRelationshipCache cache = new RedisRelationshipCache(delegate, redis, Duration.ofSeconds(30));

        assertThat(cache.findBySubjectAndResource(user, ResourceRef.global())).containsExactly(owner);
    }

    @Test
    void aWriteFailureAfterAReadIsIgnored() {
        RelationshipPort delegate = mock(RelationshipPort.class);
        PrincipalRef user = PrincipalRef.user("u1");
        Relationship owner = new Relationship("r1", user, ResourceRef.global(), "OWNER", Instant.now(), "test");
        when(delegate.findBySubjectAndResource(user, ResourceRef.global())).thenReturn(Set.of(owner));
        org.mockito.Mockito.doReturn(null).when(ops).get(anyString());     // a miss ...
        org.mockito.Mockito.doThrow(new RedisConnectionFailureException("down"))
                .when(ops).set(anyString(), anyString(), any(Duration.class));  // ... and the store of it fails
        RedisRelationshipCache cache = new RedisRelationshipCache(delegate, redis, Duration.ofSeconds(30));

        assertThat(cache.findBySubjectAndResource(user, ResourceRef.global())).containsExactly(owner);
    }

    @Test
    void aGrantThatIsSavedIsNotAnErrorBecauseTheEvictionFailed() {
        RelationshipPort delegate = mock(RelationshipPort.class);
        PrincipalRef user = PrincipalRef.user("u1");
        Relationship granted = new Relationship("r1", user, ResourceRef.global(), "ADMIN", Instant.now(), "test");
        when(delegate.grant(user, ResourceRef.global(), "ADMIN", "test")).thenReturn(granted);
        RedisRelationshipCache cache = new RedisRelationshipCache(delegate, redis, Duration.ofSeconds(30));

        assertThat(cache.grant(user, ResourceRef.global(), "ADMIN", "test")).isSameAs(granted);
        verify(delegate).grant(user, ResourceRef.global(), "ADMIN", "test");
    }

    @Test
    void rolePermissionsComeFromTheDatabaseWhenRedisIsDown() {
        RolePermissionPort delegate = mock(RolePermissionPort.class);
        Permission read = new Permission("identity", "user-read");
        when(delegate.permissionsForRole("ADMIN")).thenReturn(Set.of(read));
        RedisRolePermissionCache cache = new RedisRolePermissionCache(delegate, redis, Duration.ofSeconds(30));

        assertThat(cache.permissionsForRole("ADMIN")).containsExactly(read);
        cache.assign("ADMIN", read);                       // saved; the failing eviction is not an error
        verify(delegate).assign("ADMIN", read);
    }
}
