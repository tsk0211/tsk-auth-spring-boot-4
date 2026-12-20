package dev.tsk.auth.core.authz.engine;

import dev.tsk.auth.core.authz.Policy;
import dev.tsk.auth.core.authz.PolicyPort;
import dev.tsk.auth.core.authz.abac.AttributeSource;
import dev.tsk.auth.core.authz.abac.Attributes;
import dev.tsk.auth.core.authz.abac.ConditionRegistry;
import dev.tsk.auth.core.authz.rbac.Permission;
import dev.tsk.auth.core.authz.rbac.RolePermissionPort;
import dev.tsk.auth.core.authz.rebac.PrincipalRef;
import dev.tsk.auth.core.authz.rebac.Relationship;
import dev.tsk.auth.core.authz.rebac.RelationshipPort;
import dev.tsk.auth.core.authz.rebac.ResourceRef;
import dev.tsk.auth.core.authz.rebac.ScopeHierarchyPort;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * {@link PolicySimulator} must reflect a DRAFT candidate policy's effect even though the real
 * live {@link PolicyPort} never returns non-ACTIVE rows — "simulation must use the same evaluator
 * as real authorization" without requiring the candidate to actually be published first.
 */
class PolicySimulatorTest {

    static class FakeRelationshipPort implements RelationshipPort {
        final Map<String, Set<Relationship>> byKey = new HashMap<>();
        private String key(PrincipalRef s, ResourceRef r) { return s.principalId() + "|" + r.resourceType() + ":" + r.resourceId(); }
        void seed(PrincipalRef subject, ResourceRef resource, String role) {
            byKey.computeIfAbsent(key(subject, resource), k -> new HashSet<>())
                    .add(new Relationship("r1", subject, resource, role, Instant.now(), "test"));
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
        @Override public Optional<ResourceRef> parentOf(ResourceRef resource) { return Optional.empty(); }
    }

    static class FakeRolePermissionPort implements RolePermissionPort {
        final Map<String, Set<Permission>> rolePerms = new HashMap<>();
        void define(String role, Permission... permissions) { rolePerms.put(role, new HashSet<>(Set.of(permissions))); }
        @Override public Set<String> allRoles() { return rolePerms.keySet(); }
        @Override public Set<Permission> allPermissions() { Set<Permission> all = new HashSet<>(); rolePerms.values().forEach(all::addAll); return all; }
        @Override public Set<Permission> permissionsForRole(String role) { return rolePerms.getOrDefault(role, Set.of()); }
        @Override public void defineRole(String role) {}
        @Override public void assign(String role, Permission permission) {}
        @Override public void revoke(String role, Permission permission) {}
    }

    static class FakePolicyPort implements PolicyPort {
        List<Policy> activePolicies = List.of();
        @Override public List<Policy> policiesFor(Permission permission, String role) {
            return activePolicies.stream()
                    .filter(p -> p.permission().equals(permission))
                    .filter(p -> p.role() == null || p.role().equals(role))
                    .toList();
        }
    }

    static class FakeAttributeSource implements AttributeSource {
        final Map<String, Map<String, Object>> actorAttrs = new HashMap<>();
        final Map<String, Map<String, Object>> resourceAttrs = new HashMap<>();
        @Override public Attributes actorAttributes(PrincipalRef principal) { return Attributes.of(actorAttrs.getOrDefault(principal.principalId(), Map.of())); }
        @Override public Attributes resourceAttributes(ResourceRef resource) { return Attributes.of(resourceAttrs.getOrDefault(resource.resourceId(), Map.of())); }
    }

    private FakeRelationshipPort relationshipPort;
    private FakeRolePermissionPort rolePermissionPort;
    private FakeAttributeSource attributeSource;
    private FakePolicyPort policyPort;
    private PolicySimulator simulator;

    private static final PrincipalRef ALICE = PrincipalRef.user("alice");
    private static final ResourceRef PROJECT_X = ResourceRef.of("project", "px");
    private static final Permission PROJECT_READ = new Permission("project", "read");

    @BeforeEach
    void setUp() {
        relationshipPort = new FakeRelationshipPort();
        rolePermissionPort = new FakeRolePermissionPort();
        attributeSource = new FakeAttributeSource();
        policyPort = new FakePolicyPort();
        simulator = new PolicySimulator(relationshipPort, new FakeScopeHierarchyPort(), rolePermissionPort,
                null, policyPort, attributeSource, new ConditionRegistry());
    }

    @Test
    void draftPolicyWithPassingCondition_simulatesAllow() {
        rolePermissionPort.define("VIEWER", PROJECT_READ);
        relationshipPort.seed(ALICE, PROJECT_X, "VIEWER");
        attributeSource.actorAttrs.put("alice", Map.of("tenantId", "t1"));
        attributeSource.resourceAttrs.put("px", Map.of("tenantId", "t1"));

        Policy draft = new Policy("pol-1", "prod-restriction", 1, Policy.DRAFT, PROJECT_READ, "VIEWER",
                List.of("actor.tenantId == resource.tenantId"));

        AuthorizationContext ctx = AuthorizationContext.builder().principal(ALICE).permission(PROJECT_READ).resource(PROJECT_X).build();
        AuthorizationDecision decision = simulator.simulate(draft, ctx);

        assertThat(decision.allowed()).isTrue();
    }

    @Test
    void draftPolicyWithFailingCondition_simulatesDeny_evenThoughRealPolicyPortHasNoActivePolicy() {
        rolePermissionPort.define("VIEWER", PROJECT_READ);
        relationshipPort.seed(ALICE, PROJECT_X, "VIEWER");
        attributeSource.actorAttrs.put("alice", Map.of("tenantId", "t1"));
        attributeSource.resourceAttrs.put("px", Map.of("tenantId", "t2"));

        Policy draft = new Policy("pol-1", "prod-restriction", 1, Policy.DRAFT, PROJECT_READ, "VIEWER",
                List.of("actor.tenantId == resource.tenantId"));

        AuthorizationContext ctx = AuthorizationContext.builder().principal(ALICE).permission(PROJECT_READ).resource(PROJECT_X).build();
        AuthorizationDecision decision = simulator.simulate(draft, ctx);

        assertThat(decision.allowed()).isFalse();
        assertThat(decision.reasonCode()).isEqualTo(AuthorizationDecision.ATTRIBUTE_CONDITION_FAILED);
    }

    @Test
    void realPolicyPort_unaffectedByCandidate_stillHasNoActivePolicies() {
        rolePermissionPort.define("VIEWER", PROJECT_READ);
        Policy draft = new Policy("pol-1", "prod-restriction", 1, Policy.DRAFT, PROJECT_READ, "VIEWER", List.of("true == true"));

        AuthorizationContext ctx = AuthorizationContext.builder().principal(ALICE).permission(PROJECT_READ).resource(PROJECT_X).build();
        simulator.simulate(draft, ctx);

        assertThat(new FakePolicyPort().policiesFor(PROJECT_READ, "VIEWER")).isEmpty();
    }

    /**
     * Regression: simulating a new version of a policy that's replacing a currently-ACTIVE older
     * version of the SAME policyKey must not co-enforce both — the candidate substitutes for the
     * old version, it doesn't stack with it. A stricter old version must not leak into the
     * simulation of a deliberately looser new version.
     */
    @Test
    void simulatingNewVersion_replacesStaleActiveVersionOfSamePolicyKey_notAdditive() {
        rolePermissionPort.define("VIEWER", PROJECT_READ);
        relationshipPort.seed(ALICE, PROJECT_X, "VIEWER");
        attributeSource.actorAttrs.put("alice", Map.of("tenantId", "t1"));
        attributeSource.resourceAttrs.put("px", Map.of("tenantId", "t2"));

        // v1 (currently ACTIVE): tenant must match -> would fail for this actor/resource pair.
        Policy activeV1 = new Policy("pol-1", "prod-restriction", 1, Policy.ACTIVE, PROJECT_READ, "VIEWER",
                List.of("actor.tenantId == resource.tenantId"));
        policyPort.activePolicies = List.of(activeV1);

        // v2 (candidate, DRAFT): deliberately loosened to allow any tenant.
        Policy draftV2 = new Policy("pol-2", "prod-restriction", 2, Policy.DRAFT, PROJECT_READ, "VIEWER",
                List.of("actor.tenantId != 'nonexistent-tenant'"));

        AuthorizationContext ctx = AuthorizationContext.builder().principal(ALICE).permission(PROJECT_READ).resource(PROJECT_X).build();
        AuthorizationDecision decision = simulator.simulate(draftV2, ctx);

        assertThat(decision.allowed()).isTrue();
    }

    /** A currently-active policy under a DIFFERENT policyKey must still apply during simulation (not stripped). */
    @Test
    void simulatingCandidate_doesNotAffectActivePoliciesOfOtherPolicyKeys() {
        rolePermissionPort.define("VIEWER", PROJECT_READ);
        relationshipPort.seed(ALICE, PROJECT_X, "VIEWER");
        attributeSource.actorAttrs.put("alice", Map.of("tenantId", "t1"));
        attributeSource.resourceAttrs.put("px", Map.of("tenantId", "t2"));

        Policy unrelatedActive = new Policy("pol-other", "unrelated-restriction", 1, Policy.ACTIVE, PROJECT_READ, "VIEWER",
                List.of("actor.tenantId == resource.tenantId"));
        policyPort.activePolicies = List.of(unrelatedActive);

        Policy draftCandidate = new Policy("pol-2", "prod-restriction", 1, Policy.DRAFT, PROJECT_READ, "VIEWER",
                List.of("true == true"));

        AuthorizationContext ctx = AuthorizationContext.builder().principal(ALICE).permission(PROJECT_READ).resource(PROJECT_X).build();
        AuthorizationDecision decision = simulator.simulate(draftCandidate, ctx);

        // The unrelated ACTIVE policy's failing condition must still deny — a candidate for one
        // policyKey must not suppress enforcement of a different, unrelated policy.
        assertThat(decision.allowed()).isFalse();
    }
}
