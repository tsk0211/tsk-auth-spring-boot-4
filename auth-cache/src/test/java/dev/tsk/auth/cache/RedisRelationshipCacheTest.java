package dev.tsk.auth.cache;

import dev.tsk.auth.core.authz.rebac.PrincipalRef;
import dev.tsk.auth.core.authz.rebac.Relationship;
import dev.tsk.auth.core.authz.rebac.RelationshipPort;
import dev.tsk.auth.core.authz.rebac.ResourceRef;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;

import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** Relationships for one subject on one resource are cached, a grant clears the entry, and Redis trouble falls back to the database. */
class RedisRelationshipCacheTest {

    private static final PrincipalRef ANN = PrincipalRef.user("ann");
    private static final ResourceRef DOC = new ResourceRef("doc", "d1");

    private final Map<String, String> store = new HashMap<>();
    private final RelationshipPort delegate = mock(RelationshipPort.class);
    private final StringRedisTemplate redis = mock(StringRedisTemplate.class);
    @SuppressWarnings("unchecked")
    private final ValueOperations<String, String> values = mock(ValueOperations.class);
    private RedisRelationshipCache cache;

    @BeforeEach
    void setUp() {
        when(redis.opsForValue()).thenReturn(values);
        when(values.get(anyString())).thenAnswer(i -> store.get(i.<String>getArgument(0)));
        doAnswer(i -> store.put(i.getArgument(0), i.getArgument(1))).when(values).set(anyString(), anyString(), any(Duration.class));
        when(redis.delete(anyString())).thenAnswer(i -> store.remove(i.<String>getArgument(0)) != null);
        cache = new RedisRelationshipCache(delegate, redis);
    }

    private static Relationship rel(String role, String effect) {
        return new Relationship("RL-" + role, ANN, DOC, role, null, null, effect, null);
    }

    @Test
    void theSecondReadComesFromRedisWithEachEffectKept() {
        when(delegate.findBySubjectAndResource(ANN, DOC)).thenReturn(Set.of(rel("editor", "ALLOW"), rel("deleter", "DENY")));

        cache.findBySubjectAndResource(ANN, DOC);
        Set<Relationship> cached = cache.findBySubjectAndResource(ANN, DOC);

        verify(delegate, times(1)).findBySubjectAndResource(ANN, DOC);
        assertThat(cached).extracting(r -> r.role() + ":" + r.effect()).containsExactlyInAnyOrder("editor:ALLOW", "deleter:DENY");
        assertThat(cached).allSatisfy(r -> assertThat(r.subject()).isEqualTo(ANN));
    }

    @Test
    void anEmptyResultIsCachedAndOldEntriesWithoutAnEffectReadAsAllow() {
        when(delegate.findBySubjectAndResource(ANN, DOC)).thenReturn(Set.of());
        assertThat(cache.findBySubjectAndResource(ANN, DOC)).isEmpty();
        assertThat(cache.findBySubjectAndResource(ANN, DOC)).isEmpty();
        verify(delegate, times(1)).findBySubjectAndResource(ANN, DOC);

        store.replaceAll((k, v) -> "viewer,,owner:DENY");
        assertThat(cache.findBySubjectAndResource(ANN, DOC)).extracting(Relationship::effect)
                .containsExactlyInAnyOrder("ALLOW", "DENY");
    }

    @Test
    void grantsClearTheEntryButARevokeWaitsForTheTtl() {
        when(delegate.findBySubjectAndResource(ANN, DOC)).thenReturn(Set.of());
        cache.findBySubjectAndResource(ANN, DOC);
        cache.grant(ANN, DOC, "editor", "admin");
        assertThat(store).isEmpty();

        cache.findBySubjectAndResource(ANN, DOC);
        cache.grant(ANN, DOC, "deleter", "admin", "DENY");
        assertThat(store).isEmpty();
        verify(delegate).grant(ANN, DOC, "deleter", "admin", "DENY");

        cache.findBySubjectAndResource(ANN, DOC);
        cache.revoke("RL1");
        verify(delegate).revoke("RL1");
        assertThat(store).hasSize(1);
    }

    @Test
    void otherLookupsGoStraightToTheDatabase() {
        cache.findBySubject(ANN);
        cache.findByResourceAndRole(DOC, "editor");
        verify(delegate).findBySubject(ANN);
        verify(delegate).findByResourceAndRole(DOC, "editor");
    }

    @Test
    void redisTroubleNeverBlocksAuthorization() {
        when(delegate.findBySubjectAndResource(ANN, DOC)).thenReturn(Set.of(rel("editor", "ALLOW")));
        when(values.get(anyString())).thenThrow(new IllegalStateException("redis down"));
        assertThat(cache.findBySubjectAndResource(ANN, DOC)).hasSize(1);

        org.mockito.Mockito.doReturn(null).when(values).get(anyString());
        doThrow(new IllegalStateException("redis full")).when(values).set(anyString(), anyString(), any(Duration.class));
        assertThat(cache.findBySubjectAndResource(ANN, DOC)).hasSize(1);

        doThrow(new IllegalStateException("redis down")).when(redis).delete(anyString());
        cache.grant(ANN, DOC, "editor", "admin");
        verify(delegate).grant(ANN, DOC, "editor", "admin");
    }
}
