package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.core.authz.rebac.PrincipalRef;
import dev.tsk.auth.core.authz.rebac.Relationship;
import dev.tsk.auth.core.authz.rebac.RelationshipPort;
import dev.tsk.auth.core.authz.rebac.ResourceRef;
import dev.tsk.auth.core.authz.rebac.ScopeHierarchyPort;
import dev.tsk.auth.core.authz.resource.TskResourceProviderRegistry;
import dev.tsk.auth.core.authz.resource.TskResourceRegistry;
import dev.tsk.auth.core.authz.resource.ResourceDescriptor;
import dev.tsk.auth.core.authz.resource.ResourceProvider;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;

import java.time.Instant;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * {@link ResourceDiscoveryController}: proves discovery is itself authorized — results are
 * filtered to resources the caller has some administrative standing on, not a raw provider dump.
 */
class ResourceDiscoveryControllerTest {

    static class FakeRelationshipPort implements RelationshipPort {
        final Map<String, Set<Relationship>> byKey = new HashMap<>();
        private String key(PrincipalRef s, ResourceRef r) { return s.principalId() + "|" + r.resourceType() + ":" + r.resourceId(); }
        void seed(PrincipalRef subject, ResourceRef resource, String role) {
            byKey.computeIfAbsent(key(subject, resource), k -> new HashSet<>())
                    .add(new Relationship("r1", subject, resource, role, Instant.now(), "test"));
        }
        void seedDeny(PrincipalRef subject, ResourceRef resource, String role) {
            byKey.computeIfAbsent(key(subject, resource), k -> new HashSet<>())
                    .add(new Relationship("r-deny", subject, resource, role, Instant.now(), "test",
                            Relationship.EFFECT_DENY, Relationship.STATUS_ACTIVE));
        }
        @Override public Set<Relationship> findBySubject(PrincipalRef subject) { return Set.of(); }
        @Override public Set<Relationship> findBySubjectAndResource(PrincipalRef subject, ResourceRef resource) {
            return byKey.getOrDefault(key(subject, resource), Set.of());
        }
        @Override public Set<Relationship> findByResourceAndRole(ResourceRef resource, String role) { return Set.of(); }
        @Override public Relationship grant(PrincipalRef subject, ResourceRef resource, String role, String grantedBy) { return null; }
        @Override public void revoke(String relationshipId) {}
    }

    static class FakeScopeHierarchyPort implements ScopeHierarchyPort {
        final Map<ResourceRef, ResourceRef> parents = new HashMap<>();
        @Override public Optional<ResourceRef> parentOf(ResourceRef resource) { return Optional.ofNullable(parents.get(resource)); }
    }

    static class FakeProjectProvider implements ResourceProvider {
        @Override public String resourceType() { return "project"; }
        @Override public List<DiscoveredResource> search(String search) {
            return List.of(new DiscoveredResource("px", "Project X"), new DiscoveredResource("py", "Project Y"));
        }
    }

    private FakeRelationshipPort relationshipPort;
    private FakeScopeHierarchyPort scopeHierarchyPort;
    private TskResourceRegistry resourceRegistry;
    private TskResourceDiscoveryController controller;
    private Authentication actorAuth;

    @BeforeEach
    void setUp() {
        relationshipPort = new FakeRelationshipPort();
        scopeHierarchyPort = new FakeScopeHierarchyPort();
        resourceRegistry = new TskResourceRegistry();
        resourceRegistry.register(new ResourceDescriptor("project", Object.class, "id"));

        controller = new TskResourceDiscoveryController(resourceRegistry,
                new TskResourceProviderRegistry(List.of(new FakeProjectProvider())),
                relationshipPort, scopeHierarchyPort);

        actorAuth = new UsernamePasswordAuthenticationToken("actor-1", null, List.of());
    }

    @Test
    void unknownResourceType_badRequest() {
        ResponseEntity<?> resp = controller.resources("ghost-type", "", actorAuth);
        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
    }

    @Test
    void filtersOutResourcesTheCallerHasNoStandingOn() {
        relationshipPort.seed(PrincipalRef.user("actor-1"), ResourceRef.of("project", "px"), "ADMIN");

        ResponseEntity<?> resp = controller.resources("project", "", actorAuth);

        @SuppressWarnings("unchecked")
        Map<String, Object> body = (Map<String, Object>) resp.getBody();
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> items = (List<Map<String, Object>>) body.get("items");
        assertThat(items).hasSize(1);
        assertThat(items.get(0).get("id")).isEqualTo("px");
    }

    @Test
    void globalScopeRelationship_seesEverything() {
        relationshipPort.seed(PrincipalRef.user("actor-1"), ResourceRef.global(), "ADMIN");

        ResponseEntity<?> resp = controller.resources("project", "", actorAuth);

        @SuppressWarnings("unchecked")
        Map<String, Object> body = (Map<String, Object>) resp.getBody();
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> items = (List<Map<String, Object>>) body.get("items");
        assertThat(items).hasSize(2);
    }

    @Test
    void noStandingAnywhere_seesNothing() {
        ResponseEntity<?> resp = controller.resources("project", "", actorAuth);

        @SuppressWarnings("unchecked")
        Map<String, Object> body = (Map<String, Object>) resp.getBody();
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> items = (List<Map<String, Object>>) body.get("items");
        assertThat(items).isEmpty();
    }

    @Test
    void ancestorScopedRelationship_seesDescendantResource() {
        ResourceRef workspace = ResourceRef.of("workspace", "w1");
        scopeHierarchyPort.parents.put(ResourceRef.of("project", "px"), workspace);
        relationshipPort.seed(PrincipalRef.user("actor-1"), workspace, "WORKSPACE_ADMIN");

        ResponseEntity<?> resp = controller.resources("project", "", actorAuth);

        @SuppressWarnings("unchecked")
        Map<String, Object> body = (Map<String, Object>) resp.getBody();
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> items = (List<Map<String, Object>>) body.get("items");
        assertThat(items).extracting(m -> m.get("id")).contains("px");
    }

    /** Regression: a DENY-only relationship confers no "reach" — it restricts, it doesn't grant visibility. */
    @Test
    void denyOnlyRelationship_doesNotGrantReach() {
        relationshipPort.seedDeny(PrincipalRef.user("actor-1"), ResourceRef.of("project", "px"), "BANNED");

        ResponseEntity<?> resp = controller.resources("project", "", actorAuth);

        @SuppressWarnings("unchecked")
        Map<String, Object> body = (Map<String, Object>) resp.getBody();
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> items = (List<Map<String, Object>>) body.get("items");
        assertThat(items).isEmpty();
    }

    @Test
    void denyOnlyGlobalRelationship_doesNotGrantReach() {
        relationshipPort.seedDeny(PrincipalRef.user("actor-1"), ResourceRef.global(), "BANNED");

        ResponseEntity<?> resp = controller.resources("project", "", actorAuth);

        @SuppressWarnings("unchecked")
        Map<String, Object> body = (Map<String, Object>) resp.getBody();
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> items = (List<Map<String, Object>>) body.get("items");
        assertThat(items).isEmpty();
    }
}
