package dev.tsk.auth.cache;

import dev.tsk.auth.core.authz.rebac.PrincipalRef;
import dev.tsk.auth.core.authz.rebac.Relationship;
import dev.tsk.auth.core.authz.rebac.RelationshipPort;
import dev.tsk.auth.core.authz.rebac.ResourceRef;
import org.springframework.data.redis.core.StringRedisTemplate;

import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * {@link RelationshipPort} decorator: caches {@link #findBySubjectAndResource} — the hot-path
 * lookup {@code RbacRoleGrantRule} makes on every authorization decision — in Redis with a short,
 * bounded TTL. Only the role name and {@link Relationship#effect()} are cached per relationship
 * (the only fields the engine's rule pipeline actually reads off a matched relationship — see
 * {@code RbacRoleGrantRule}); on a cache hit, reconstructed {@link Relationship} instances carry a
 * synthetic id/grantedAt/grantedBy, so callers that need the real audit metadata (e.g. the admin
 * API listing a user's relationships) should go through {@link #findBySubject} instead, which is
 * NOT cached and always hits the delegate directly. The delegate only ever returns ACTIVE rows
 * (see {@code JpaRelationshipStore}), so nothing REVOKED is ever cached — no {@code status} needs
 * to survive the round-trip, only {@code effect}: losing it on a cache hit would silently turn a
 * DENY assignment back into an unrestricted ALLOW for up to the TTL window.
 *
 * {@link #grant}/{@link #revoke} write through to the delegate first, then evict; {@link #revoke}
 * evicts by id alone (no subject/resource known at that call site), so it relies on the bounded
 * TTL rather than a targeted eviction — acceptable since role revocation is an infrequent admin
 * operation, not a request-path write, and the TTL default (30s) bounds the exposure window.
 */
public class RedisRelationshipCache implements RelationshipPort {

    private static final org.slf4j.Logger log = org.slf4j.LoggerFactory.getLogger(RedisRelationshipCache.class);
    private static final String KEY_PREFIX = "tsk:auth:rel:";

    private final RelationshipPort delegate;
    private final StringRedisTemplate redis;
    private final Duration ttl;

    public RedisRelationshipCache(RelationshipPort delegate, StringRedisTemplate redis, Duration ttl) {
        this.delegate = delegate;
        this.redis = redis;
        this.ttl = ttl;
    }

    public RedisRelationshipCache(RelationshipPort delegate, StringRedisTemplate redis) {
        this(delegate, redis, Duration.ofSeconds(30));
    }

    @Override
    public Set<Relationship> findBySubject(PrincipalRef subject) {
        return delegate.findBySubject(subject);
    }

    @Override
    public Set<Relationship> findBySubjectAndResource(PrincipalRef subject, ResourceRef resource) {
        String key = key(subject, resource);
        try {
            String cached = redis.opsForValue().get(key);
            if (cached != null) {
                return deserialize(subject, resource, cached);
            }
        } catch (RuntimeException e) {
            // A cache outage must not become an authorization outage: the engine denies on any error, so an
            // exception here would refuse every protected request until Redis is back. The database is the truth.
            log.warn("[tsk-auth/cache] Redis read failed, using the database: {}", e.getClass().getSimpleName());
            return delegate.findBySubjectAndResource(subject, resource);
        }
        Set<Relationship> resolved = delegate.findBySubjectAndResource(subject, resource);
        try {
            redis.opsForValue().set(key, serialize(resolved), ttl);
        } catch (RuntimeException e) {
            log.warn("[tsk-auth/cache] Redis write failed, not caching: {}", e.getClass().getSimpleName());
        }
        return resolved;
    }

    @Override
    public Set<Relationship> findByResourceAndRole(ResourceRef resource, String role) {
        return delegate.findByResourceAndRole(resource, role);
    }

    @Override
    public Relationship grant(PrincipalRef subject, ResourceRef resource, String role, String grantedBy) {
        Relationship granted = delegate.grant(subject, resource, role, grantedBy);
        evict(key(subject, resource));
        return granted;
    }

    @Override
    public Relationship grant(PrincipalRef subject, ResourceRef resource, String role, String grantedBy, String effect) {
        Relationship granted = delegate.grant(subject, resource, role, grantedBy, effect);
        evict(key(subject, resource));
        return granted;
    }

    @Override
    public void revoke(String relationshipId) {
        delegate.revoke(relationshipId);
        // No subject/resource known here for a targeted evict — see class Javadoc; the TTL bounds
        // how long a revoked relationship could still be served from a cached entry.
    }

    /** The grant is already saved: a failing eviction must not turn it into an error (the TTL bounds the stale entry). */
    private void evict(String key) {
        try {
            redis.delete(key);
        } catch (RuntimeException e) {
            log.warn("[tsk-auth/cache] Redis eviction failed, the entry expires on its own: {}", e.getClass().getSimpleName());
        }
    }

    private static String key(PrincipalRef subject, ResourceRef resource) {
        return KEY_PREFIX + subject.principalType() + ":" + subject.principalId()
                + "|" + resource.resourceType() + ":" + resource.resourceId();
    }

    private static String serialize(Set<Relationship> relationships) {
        // "role:effect" pairs — effect must survive the round-trip, see class Javadoc.
        return relationships.stream()
                .map(r -> r.role() + ":" + r.effect())
                .collect(Collectors.joining(","));
    }

    private static Set<Relationship> deserialize(PrincipalRef subject, ResourceRef resource, String value) {
        if (value.isBlank()) return Set.of();
        Set<Relationship> out = new LinkedHashSet<>();
        for (String entry : value.split(",")) {
            if (entry.isBlank()) continue;
            String[] parts = entry.split(":", 2);
            String role = parts[0];
            String effect = parts.length > 1 ? parts[1] : Relationship.EFFECT_ALLOW;
            out.add(new Relationship("cache:" + entry, subject, resource, role, Instant.EPOCH, null, effect, Relationship.STATUS_ACTIVE));
        }
        return out;
    }
}
