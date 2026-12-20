package dev.tsk.auth.cache;

import dev.tsk.auth.core.authz.rbac.Permission;
import dev.tsk.auth.core.authz.rbac.RolePermissionPort;
import org.springframework.data.redis.core.StringRedisTemplate;

import java.time.Duration;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * {@link RolePermissionPort} decorator: caches {@link #permissionsForRole(String)} in Redis with a
 * short, bounded TTL so the policy engine doesn't re-query persistence on every request. Every
 * write goes through to the delegate first, then evicts the cache key for that role — so a
 * revoked permission takes effect on the very next read, not just after the TTL expires (the TTL
 * is a second line of defense against a missed/failed eviction, not the primary invalidation
 * mechanism, per the "stale authorization = stale caching" security gate this design must respect).
 */
public class RedisRolePermissionCache implements RolePermissionPort {

    private static final org.slf4j.Logger log = org.slf4j.LoggerFactory.getLogger(RedisRolePermissionCache.class);
    private static final String KEY_PREFIX = "tsk:auth:rolePerms:";

    private final RolePermissionPort delegate;
    private final StringRedisTemplate redis;
    private final Duration ttl;

    public RedisRolePermissionCache(RolePermissionPort delegate, StringRedisTemplate redis, Duration ttl) {
        this.delegate = delegate;
        this.redis = redis;
        this.ttl = ttl;
    }

    public RedisRolePermissionCache(RolePermissionPort delegate, StringRedisTemplate redis) {
        this(delegate, redis, Duration.ofSeconds(30));
    }

    @Override
    public Set<String> allRoles() {
        return delegate.allRoles();
    }

    @Override
    public Set<Permission> allPermissions() {
        return delegate.allPermissions();
    }

    @Override
    public Set<Permission> permissionsForRole(String role) {
        String key = KEY_PREFIX + role;
        try {
            String cached = redis.opsForValue().get(key);
            if (cached != null) {
                return deserialize(cached);
            }
        } catch (RuntimeException e) {
            // see RedisRelationshipCache: a cache outage must not deny every protected request
            log.warn("[tsk-auth/cache] Redis read failed, using the database: {}", e.getClass().getSimpleName());
            return delegate.permissionsForRole(role);
        }
        Set<Permission> resolved = delegate.permissionsForRole(role);
        try {
            redis.opsForValue().set(key, serialize(resolved), ttl);
        } catch (RuntimeException e) {
            log.warn("[tsk-auth/cache] Redis write failed, not caching: {}", e.getClass().getSimpleName());
        }
        return resolved;
    }

    @Override
    public void defineRole(String role) {
        delegate.defineRole(role);
        evict(KEY_PREFIX + role);
    }

    @Override
    public void assign(String role, Permission permission) {
        delegate.assign(role, permission);
        evict(KEY_PREFIX + role);
    }

    @Override
    public void revoke(String role, Permission permission) {
        delegate.revoke(role, permission);
        evict(KEY_PREFIX + role);
    }

    /** The change is already saved: a failing eviction must not turn it into an error (the TTL bounds the stale entry). */
    private void evict(String key) {
        try {
            redis.delete(key);
        } catch (RuntimeException e) {
            log.warn("[tsk-auth/cache] Redis eviction failed, the entry expires on its own: {}", e.getClass().getSimpleName());
        }
    }

    private static String serialize(Set<Permission> permissions) {
        return permissions.stream().map(Permission::toString).collect(Collectors.joining(","));
    }

    private static Set<Permission> deserialize(String value) {
        if (value.isBlank()) return Set.of();
        Set<Permission> out = new LinkedHashSet<>();
        for (String token : value.split(",")) {
            if (!token.isBlank()) out.add(Permission.parse(token));
        }
        return out;
    }
}
