package dev.tsk.auth.core.authz.engine;

import dev.tsk.auth.core.authz.Policy;
import dev.tsk.auth.core.authz.PolicyPort;
import dev.tsk.auth.core.authz.abac.AttributeSource;
import dev.tsk.auth.core.authz.abac.Attributes;
import dev.tsk.auth.core.authz.abac.ConditionRegistry;
import dev.tsk.auth.core.authz.engine.rule.AbacConditionRule;
import dev.tsk.auth.core.authz.engine.rule.RbacRoleGrantRule;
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
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;

class TskPolicyEngineTest {

    /** Fake RelationshipPort: in-memory map keyed by (subject, resource). */
    static class FakeRelationshipPort implements RelationshipPort {
        final Map<String, Set<Relationship>> byKey = new HashMap<>();
        final AtomicInteger idSeq = new AtomicInteger();

        private String key(PrincipalRef subject, ResourceRef resource) {
            return subject.principalType() + ":" + subject.principalId() + "|" +
                    resource.resourceType() + ":" + resource.resourceId();
        }

        void seed(PrincipalRef subject, ResourceRef resource, String role) {
            byKey.computeIfAbsent(key(subject, resource), k -> new HashSet<>())
                    .add(new Relationship("r" + idSeq.incrementAndGet(), subject, resource, role, Instant.now(), "test"));
        }

        void seedDeny(PrincipalRef subject, ResourceRef resource, String role) {
            byKey.computeIfAbsent(key(subject, resource), k -> new HashSet<>())
                    .add(new Relationship("r" + idSeq.incrementAndGet(), subject, resource, role, Instant.now(), "test",
                            Relationship.EFFECT_DENY, Relationship.STATUS_ACTIVE));
        }

        void seedRevoked(PrincipalRef subject, ResourceRef resource, String role) {
            byKey.computeIfAbsent(key(subject, resource), k -> new HashSet<>())
                    .add(new Relationship("r" + idSeq.incrementAndGet(), subject, resource, role, Instant.now(), "test",
                            Relationship.EFFECT_ALLOW, Relationship.STATUS_REVOKED));
        }

        @Override
        public Set<Relationship> findBySubject(PrincipalRef subject) {
            Set<Relationship> all = new HashSet<>();
            byKey.forEach((k, v) -> { if (k.startsWith(subject.principalType() + ":" + subject.principalId() + "|")) all.addAll(v); });
            return all;
        }

        @Override
        public Set<Relationship> findBySubjectAndResource(PrincipalRef subject, ResourceRef resource) {
            return byKey.getOrDefault(key(subject, resource), Set.of());
        }

        @Override
        public Set<Relationship> findByResourceAndRole(ResourceRef resource, String role) {
            Set<Relationship> out = new HashSet<>();
            byKey.forEach((k, v) -> v.forEach(r -> {
                if (r.resource().equals(resource) && r.role().equals(role)) out.add(r);
            }));
            return out;
        }

        @Override
        public Relationship grant(PrincipalRef subject, ResourceRef resource, String role, String grantedBy) {
            Relationship r = new Relationship("r" + idSeq.incrementAndGet(), subject, resource, role, Instant.now(), grantedBy);
            byKey.computeIfAbsent(key(subject, resource), k -> new HashSet<>()).add(r);
            return r;
        }

        @Override
        public void revoke(String relationshipId) {
            byKey.values().forEach(set -> set.removeIf(r -> r.id().equals(relationshipId)));
        }
    }

    /** Fake ScopeHierarchyPort: static parent map, PROJECT -> WORKSPACE. */
    static class FakeScopeHierarchyPort implements ScopeHierarchyPort {
        final Map<ResourceRef, ResourceRef> parents = new HashMap<>();

        @Override
        public Optional<ResourceRef> parentOf(ResourceRef resource) {
            return Optional.ofNullable(parents.get(resource));
        }
    }

    /** Fake RolePermissionPort: static role -> permissions map. */
    static class FakeRolePermissionPort implements RolePermissionPort {
        final Map<String, Set<Permission>> rolePerms = new HashMap<>();

        void define(String role, Permission... permissions) {
            rolePerms.put(role, new HashSet<>(Set.of(permissions)));
        }

        @Override
        public Set<String> allRoles() { return rolePerms.keySet(); }

        @Override
        public Set<Permission> allPermissions() {
            Set<Permission> all = new HashSet<>();
            rolePerms.values().forEach(all::addAll);
            return all;
        }

        @Override
        public Set<Permission> permissionsForRole(String role) {
            return rolePerms.getOrDefault(role, Set.of());
        }

        @Override
        public void defineRole(String role) { rolePerms.putIfAbsent(role, new HashSet<>()); }

        @Override
        public void assign(String role, Permission permission) {
            rolePerms.computeIfAbsent(role, k -> new HashSet<>()).add(permission);
        }

        @Override
        public void revoke(String role, Permission permission) {
            rolePerms.getOrDefault(role, Set.of()).remove(permission);
        }
    }

    static class FakePolicyPort implements PolicyPort {
        final List<Policy> policies = new java.util.ArrayList<>();

        @Override
        public List<Policy> policiesFor(Permission permission, String role) {
            return policies.stream()
                    .filter(p -> p.permission().equals(permission))
                    .filter(p -> p.role() == null || p.role().equals(role))
                    .toList();
        }
    }

    static class FakeAttributeSource implements AttributeSource {
        final Map<String, Map<String, Object>> actorAttrs = new HashMap<>();
        final Map<String, Map<String, Object>> resourceAttrs = new HashMap<>();

        @Override
        public Attributes actorAttributes(PrincipalRef principal) {
            return Attributes.of(actorAttrs.getOrDefault(principal.principalId(), Map.of()));
        }

        @Override
        public Attributes resourceAttributes(ResourceRef resource) {
            return Attributes.of(resourceAttrs.getOrDefault(resource.resourceId(), Map.of()));
        }
    }

    static class ThrowingRule implements AuthorizationRule {
        @Override
        public RuleVerdict evaluate(AuthorizationContext ctx, EvaluationState state) {
            throw new RuntimeException("port down");
        }
    }

    private FakeRelationshipPort relationshipPort;
    private FakeScopeHierarchyPort scopeHierarchyPort;
    private FakeRolePermissionPort rolePermissionPort;
    private FakePolicyPort policyPort;
    private FakeAttributeSource attributeSource;
    private ConditionRegistry conditionRegistry;

    private static final PrincipalRef ALICE = PrincipalRef.user("alice");
    private static final ResourceRef PROJECT_X = ResourceRef.of("project", "px");
    private static final ResourceRef WORKSPACE_W = ResourceRef.of("workspace", "w1");
    private static final Permission PROJECT_READ = new Permission("project", "read");

    @BeforeEach
    void setUp() {
        relationshipPort = new FakeRelationshipPort();
        scopeHierarchyPort = new FakeScopeHierarchyPort();
        rolePermissionPort = new FakeRolePermissionPort();
        policyPort = new FakePolicyPort();
        attributeSource = new FakeAttributeSource();
        conditionRegistry = new ConditionRegistry();
    }

    private TskPolicyEngine engine() {
        return new TskPolicyEngine(List.of(
                new RbacRoleGrantRule(relationshipPort, scopeHierarchyPort, rolePermissionPort),
                new AbacConditionRule(policyPort, attributeSource, conditionRegistry)
        ));
    }

    private TskPolicyEngine engineWithRegistry(dev.tsk.auth.core.authz.resource.ResourceRegistry resourceRegistry) {
        return new TskPolicyEngine(List.of(
                new RbacRoleGrantRule(relationshipPort, scopeHierarchyPort, rolePermissionPort, resourceRegistry),
                new AbacConditionRule(policyPort, attributeSource, conditionRegistry)
        ));
    }

    private AuthorizationContext ctxFor(ResourceRef resource, Permission permission) {
        return AuthorizationContext.builder()
                .principal(ALICE)
                .permission(permission)
                .resource(resource)
                .build();
    }

    @Test
    void unknownRoleGrantsNothing_denies() {
        relationshipPort.seed(ALICE, PROJECT_X, "GHOST_ROLE");
        // GHOST_ROLE never defined in rolePermissionPort -> permissionsForRole returns empty
        AuthorizationDecision decision = engine().authorize(ctxFor(PROJECT_X, PROJECT_READ));
        assertThat(decision.allowed()).isFalse();
    }

    @Test
    void missingRelationship_denies() {
        rolePermissionPort.define("VIEWER", PROJECT_READ);
        AuthorizationDecision decision = engine().authorize(ctxFor(PROJECT_X, PROJECT_READ));
        assertThat(decision.allowed()).isFalse();
        assertThat(decision.reasonCode()).isEqualTo(AuthorizationDecision.NO_RELATIONSHIP);
    }

    @Test
    void relationshipPlusPermission_noConditions_allows() {
        rolePermissionPort.define("VIEWER", PROJECT_READ);
        relationshipPort.seed(ALICE, PROJECT_X, "VIEWER");
        AuthorizationDecision decision = engine().authorize(ctxFor(PROJECT_X, PROJECT_READ));
        assertThat(decision.allowed()).isTrue();
    }

    @Test
    void trueCondition_allows() {
        rolePermissionPort.define("VIEWER", PROJECT_READ);
        relationshipPort.seed(ALICE, PROJECT_X, "VIEWER");
        policyPort.policies.add(new Policy("pol1", PROJECT_READ, "VIEWER",
                List.of("actor.tenantId == resource.tenantId")));
        attributeSource.actorAttrs.put("alice", Map.of("tenantId", "t1"));
        attributeSource.resourceAttrs.put("px", Map.of("tenantId", "t1"));

        AuthorizationDecision decision = engine().authorize(ctxFor(PROJECT_X, PROJECT_READ));
        assertThat(decision.allowed()).isTrue();
    }

    @Test
    void falseCondition_denies() {
        rolePermissionPort.define("VIEWER", PROJECT_READ);
        relationshipPort.seed(ALICE, PROJECT_X, "VIEWER");
        policyPort.policies.add(new Policy("pol1", PROJECT_READ, "VIEWER",
                List.of("actor.tenantId == resource.tenantId")));
        attributeSource.actorAttrs.put("alice", Map.of("tenantId", "t1"));
        attributeSource.resourceAttrs.put("px", Map.of("tenantId", "t2"));

        AuthorizationDecision decision = engine().authorize(ctxFor(PROJECT_X, PROJECT_READ));
        assertThat(decision.allowed()).isFalse();
        assertThat(decision.reasonCode()).isEqualTo(AuthorizationDecision.ATTRIBUTE_CONDITION_FAILED);
    }

    @Test
    void scopeHierarchyWalk_parentRelationshipGrantsChildAccess() {
        rolePermissionPort.define("WORKSPACE_ADMIN", PROJECT_READ);
        relationshipPort.seed(ALICE, WORKSPACE_W, "WORKSPACE_ADMIN");
        scopeHierarchyPort.parents.put(PROJECT_X, WORKSPACE_W);

        AuthorizationDecision decision = engine().authorize(ctxFor(PROJECT_X, PROJECT_READ));
        assertThat(decision.allowed()).isTrue();
    }

    @Test
    void crossScopeRoleDoesNotLeak() {
        rolePermissionPort.define("WORKSPACE_ADMIN", PROJECT_READ);
        ResourceRef otherWorkspace = ResourceRef.of("workspace", "w2");
        relationshipPort.seed(ALICE, otherWorkspace, "WORKSPACE_ADMIN");
        scopeHierarchyPort.parents.put(PROJECT_X, WORKSPACE_W); // px belongs to w1, not w2

        AuthorizationDecision decision = engine().authorize(ctxFor(PROJECT_X, PROJECT_READ));
        assertThat(decision.allowed()).isFalse();
    }

    @Test
    void portThrows_failsClosed() {
        TskPolicyEngine engine = new TskPolicyEngine(List.of(new ThrowingRule()));
        AuthorizationDecision decision = engine.authorize(ctxFor(PROJECT_X, PROJECT_READ));
        assertThat(decision.allowed()).isFalse();
        assertThat(decision.reasonCode()).isEqualTo(AuthorizationDecision.PORT_ERROR);
    }

    @Test
    void noRuleMatched_denies() {
        TskPolicyEngine engine = new TskPolicyEngine(List.of());
        AuthorizationDecision decision = engine.authorize(ctxFor(PROJECT_X, PROJECT_READ));
        assertThat(decision.allowed()).isFalse();
        assertThat(decision.reasonCode()).isEqualTo(AuthorizationDecision.NO_RELATIONSHIP);
    }

    @Test
    void wildcardPermissionMatches() {
        rolePermissionPort.define("OWNER", new Permission("project", "*"));
        relationshipPort.seed(ALICE, PROJECT_X, "OWNER");
        AuthorizationDecision decision = engine().authorize(ctxFor(PROJECT_X, PROJECT_READ));
        assertThat(decision.allowed()).isTrue();
    }

    /**
     * Regression for the cross-role ABAC over-denial bug: an unconditional grant from one role
     * (ADMIN) must not be vetoed by a failing condition attached to a different role (CONTRACTOR)
     * that separately also grants the same permission on the same resource.
     */
    @Test
    void unconditionalGrantFromOneRole_notVetoedByFailingConditionOnAnotherRole() {
        rolePermissionPort.define("ADMIN", PROJECT_READ);
        rolePermissionPort.define("CONTRACTOR", PROJECT_READ);
        relationshipPort.seed(ALICE, PROJECT_X, "ADMIN");
        relationshipPort.seed(ALICE, PROJECT_X, "CONTRACTOR");
        // Only CONTRACTOR's grant is conditioned, and the condition fails.
        policyPort.policies.add(new Policy("pol1", PROJECT_READ, "CONTRACTOR",
                List.of("actor.tenantId == resource.tenantId")));
        attributeSource.actorAttrs.put("alice", Map.of("tenantId", "t1"));
        attributeSource.resourceAttrs.put("px", Map.of("tenantId", "t2"));

        AuthorizationDecision decision = engine().authorize(ctxFor(PROJECT_X, PROJECT_READ));
        assertThat(decision.allowed()).isTrue();
    }

    /** Symmetric case: if every granting relationship's conditions fail, still deny. */
    @Test
    void allGrantingPathsFailConditions_denies() {
        rolePermissionPort.define("CONTRACTOR", PROJECT_READ);
        rolePermissionPort.define("VENDOR", PROJECT_READ);
        relationshipPort.seed(ALICE, PROJECT_X, "CONTRACTOR");
        relationshipPort.seed(ALICE, PROJECT_X, "VENDOR");
        policyPort.policies.add(new Policy("pol1", PROJECT_READ, "CONTRACTOR",
                List.of("actor.tenantId == resource.tenantId")));
        policyPort.policies.add(new Policy("pol2", PROJECT_READ, "VENDOR",
                List.of("actor.tenantId == resource.tenantId")));
        attributeSource.actorAttrs.put("alice", Map.of("tenantId", "t1"));
        attributeSource.resourceAttrs.put("px", Map.of("tenantId", "t2"));

        AuthorizationDecision decision = engine().authorize(ctxFor(PROJECT_X, PROJECT_READ));
        assertThat(decision.allowed()).isFalse();
        assertThat(decision.reasonCode()).isEqualTo(AuthorizationDecision.ATTRIBUTE_CONDITION_FAILED);
    }

    // ── Phase 1: explicit DENY assignments, precedence, order-independence ─────────

    @Test
    void applicableAllow_allows() {
        rolePermissionPort.define("VIEWER", PROJECT_READ);
        relationshipPort.seed(ALICE, PROJECT_X, "VIEWER");
        AuthorizationDecision decision = engine().authorize(ctxFor(PROJECT_X, PROJECT_READ));
        assertThat(decision.allowed()).isTrue();
    }

    @Test
    void noApplicableAllow_denies() {
        AuthorizationDecision decision = engine().authorize(ctxFor(PROJECT_X, PROJECT_READ));
        assertThat(decision.allowed()).isFalse();
    }

    /** Core invariant: applicable ALLOW + applicable explicit DENY -> DENY, regardless of which was recorded first. */
    @Test
    void explicitDenyOverridesAllow() {
        rolePermissionPort.define("ADMIN", PROJECT_READ);
        rolePermissionPort.define("SUSPENDED", PROJECT_READ);
        relationshipPort.seed(ALICE, PROJECT_X, "ADMIN");
        relationshipPort.seedDeny(ALICE, PROJECT_X, "SUSPENDED");

        AuthorizationDecision decision = engine().authorize(ctxFor(PROJECT_X, PROJECT_READ));
        assertThat(decision.allowed()).isFalse();
        assertThat(decision.reasonCode()).isEqualTo(AuthorizationDecision.EXPLICIT_DENY);
    }

    /**
     * Regression: when AbacConditionRule denies with ATTRIBUTE_CONDITION_FAILED on the ALLOW
     * path's own merits, but an unrelated explicit DENY relationship also applies to the same
     * permission, the reported reason must be EXPLICIT_DENY — the most authoritative cause — not
     * the incidental ABAC failure that happened to short-circuit the pipeline first.
     */
    @Test
    void explicitDenyReasonCode_takesPrecedenceOverAbacShortCircuitReason() {
        rolePermissionPort.define("VIEWER", PROJECT_READ);
        rolePermissionPort.define("SUSPENDED", PROJECT_READ);
        relationshipPort.seed(ALICE, PROJECT_X, "VIEWER");
        relationshipPort.seedDeny(ALICE, PROJECT_X, "SUSPENDED");
        policyPort.policies.add(new Policy("pol1", PROJECT_READ, "VIEWER",
                List.of("actor.tenantId == resource.tenantId")));
        attributeSource.actorAttrs.put("alice", Map.of("tenantId", "t1"));
        attributeSource.resourceAttrs.put("px", Map.of("tenantId", "t2"));

        AuthorizationDecision decision = engine().authorize(ctxFor(PROJECT_X, PROJECT_READ));

        assertThat(decision.allowed()).isFalse();
        assertThat(decision.reasonCode()).isEqualTo(AuthorizationDecision.EXPLICIT_DENY);
    }

    /** A DENY granted at a global scope must override an ALLOW granted on the specific resource too. */
    @Test
    void explicitDenyAtGlobalScopeOverridesResourceScopedAllow() {
        rolePermissionPort.define("ADMIN", PROJECT_READ);
        rolePermissionPort.define("BANNED", PROJECT_READ);
        relationshipPort.seed(ALICE, PROJECT_X, "ADMIN");
        relationshipPort.seedDeny(ALICE, ResourceRef.global(), "BANNED");

        AuthorizationDecision decision = engine().authorize(ctxFor(PROJECT_X, PROJECT_READ));
        assertThat(decision.allowed()).isFalse();
        assertThat(decision.reasonCode()).isEqualTo(AuthorizationDecision.EXPLICIT_DENY);
    }

    @Test
    void revokedRelationship_grantsNothing_denies() {
        rolePermissionPort.define("VIEWER", PROJECT_READ);
        relationshipPort.seedRevoked(ALICE, PROJECT_X, "VIEWER");
        AuthorizationDecision decision = engine().authorize(ctxFor(PROJECT_X, PROJECT_READ));
        assertThat(decision.allowed()).isFalse();
    }

    @Test
    void crossTenantAccess_denies() {
        // ALICE's only relationship is scoped to a different resource entirely — no hierarchy
        // link to PROJECT_X — so the request must deny, not fall back to some implicit access.
        rolePermissionPort.define("ADMIN", PROJECT_READ);
        ResourceRef otherTenantProject = ResourceRef.of("project", "other-tenant-py");
        relationshipPort.seed(ALICE, otherTenantProject, "ADMIN");

        AuthorizationDecision decision = engine().authorize(ctxFor(PROJECT_X, PROJECT_READ));
        assertThat(decision.allowed()).isFalse();
    }

    /**
     * Retrieval-order independence: the same set of relationships, discovered in either order
     * (allow-then-deny vs deny-then-allow), must yield the same decision. Exercises both
     * orderings against two fresh engines/ports rather than relying on Set iteration order, which
     * is not guaranteed to vary between runs.
     */
    @Test
    void decisionIsIndependentOfRelationshipDiscoveryOrder() {
        rolePermissionPort.define("ADMIN", PROJECT_READ);
        rolePermissionPort.define("SUSPENDED", PROJECT_READ);

        FakeRelationshipPort allowFirst = new FakeRelationshipPort();
        allowFirst.seed(ALICE, PROJECT_X, "ADMIN");
        allowFirst.seedDeny(ALICE, PROJECT_X, "SUSPENDED");

        FakeRelationshipPort denyFirst = new FakeRelationshipPort();
        denyFirst.seedDeny(ALICE, PROJECT_X, "SUSPENDED");
        denyFirst.seed(ALICE, PROJECT_X, "ADMIN");

        TskPolicyEngine engine1 = new TskPolicyEngine(List.of(
                new RbacRoleGrantRule(allowFirst, scopeHierarchyPort, rolePermissionPort),
                new AbacConditionRule(policyPort, attributeSource, conditionRegistry)));
        TskPolicyEngine engine2 = new TskPolicyEngine(List.of(
                new RbacRoleGrantRule(denyFirst, scopeHierarchyPort, rolePermissionPort),
                new AbacConditionRule(policyPort, attributeSource, conditionRegistry)));

        AuthorizationDecision d1 = engine1.authorize(ctxFor(PROJECT_X, PROJECT_READ));
        AuthorizationDecision d2 = engine2.authorize(ctxFor(PROJECT_X, PROJECT_READ));

        assertThat(d1.allowed()).isFalse();
        assertThat(d2.allowed()).isFalse();
        assertThat(d1.reasonCode()).isEqualTo(d2.reasonCode());
    }

    // ── Phase 2: Resource + Action Registry — inheritance restriction ──────────────

    @Test
    void noRegistry_hierarchyGrantInherits_legacyBehaviorPreserved() {
        rolePermissionPort.define("WORKSPACE_ADMIN", PROJECT_READ);
        relationshipPort.seed(ALICE, WORKSPACE_W, "WORKSPACE_ADMIN");
        scopeHierarchyPort.parents.put(PROJECT_X, WORKSPACE_W);

        AuthorizationDecision decision = engine().authorize(ctxFor(PROJECT_X, PROJECT_READ));
        assertThat(decision.allowed()).isTrue();
    }

    @Test
    void unregisteredTypeWithRegistryWired_stillInheritsLegacyBehavior() {
        // Registry is wired (not null), but this type was never registered in it at all — still
        // legacy-permissive, same as no registry.
        dev.tsk.auth.core.authz.resource.TskResourceRegistry registry = new dev.tsk.auth.core.authz.resource.TskResourceRegistry();

        rolePermissionPort.define("WORKSPACE_ADMIN", PROJECT_READ);
        relationshipPort.seed(ALICE, WORKSPACE_W, "WORKSPACE_ADMIN");
        scopeHierarchyPort.parents.put(PROJECT_X, WORKSPACE_W);

        AuthorizationDecision decision = engineWithRegistry(registry).authorize(ctxFor(PROJECT_X, PROJECT_READ));
        assertThat(decision.allowed()).isTrue();
    }

    /**
     * Once a type opts into Registry metadata (declares {@code actions()}), inheritance becomes an
     * explicit allow-list — a declared action with no matching {@code inheritableActions} entry
     * does NOT inherit, even though the same action would inherit for an unregistered type.
     */
    @Test
    void registeredTypeWithActionsDeclaredButNoInheritableActions_doesNotInherit() {
        dev.tsk.auth.core.authz.resource.TskResourceRegistry registry = new dev.tsk.auth.core.authz.resource.TskResourceRegistry();
        registry.register(new dev.tsk.auth.core.authz.resource.ResourceDescriptor(
                "project", Object.class, "id", List.of("read"), "workspace", Set.of(), List.of()));

        rolePermissionPort.define("WORKSPACE_ADMIN", PROJECT_READ);
        relationshipPort.seed(ALICE, WORKSPACE_W, "WORKSPACE_ADMIN");
        scopeHierarchyPort.parents.put(PROJECT_X, WORKSPACE_W);

        AuthorizationDecision decision = engineWithRegistry(registry).authorize(ctxFor(PROJECT_X, PROJECT_READ));
        assertThat(decision.allowed()).isFalse();
    }

    /** The spec's own example: a SECRET's actions must not inherit from a grant on the parent PROJECT. */
    @Test
    void nonInheritableAction_doesNotInheritFromParentGrant() {
        ResourceRef secret = ResourceRef.of("secret", "s1");
        Permission secretRead = new Permission("secret", "read");

        dev.tsk.auth.core.authz.resource.TskResourceRegistry registry = new dev.tsk.auth.core.authz.resource.TskResourceRegistry();
        registry.register(new dev.tsk.auth.core.authz.resource.ResourceDescriptor(
                "secret", Object.class, "id", List.of("read", "rotate"), "project", Set.of(), List.of()));

        rolePermissionPort.define("PROJECT_ADMIN", secretRead);
        relationshipPort.seed(ALICE, PROJECT_X, "PROJECT_ADMIN");
        scopeHierarchyPort.parents.put(secret, PROJECT_X);

        AuthorizationDecision decision = engineWithRegistry(registry).authorize(ctxFor(secret, secretRead));
        assertThat(decision.allowed()).isFalse();
    }

    /** A direct grant on the SECRET itself still works even though inheritance from the parent is restricted. */
    @Test
    void nonInheritableAction_directGrantOnResourceItselfStillWorks() {
        ResourceRef secret = ResourceRef.of("secret", "s1");
        Permission secretRead = new Permission("secret", "read");

        dev.tsk.auth.core.authz.resource.TskResourceRegistry registry = new dev.tsk.auth.core.authz.resource.TskResourceRegistry();
        registry.register(new dev.tsk.auth.core.authz.resource.ResourceDescriptor(
                "secret", Object.class, "id", List.of("read", "rotate"), "project", Set.of(), List.of()));

        rolePermissionPort.define("SECRET_READER", secretRead);
        relationshipPort.seed(ALICE, secret, "SECRET_READER");
        scopeHierarchyPort.parents.put(secret, PROJECT_X);

        AuthorizationDecision decision = engineWithRegistry(registry).authorize(ctxFor(secret, secretRead));
        assertThat(decision.allowed()).isTrue();
    }

    /** An AGENT's actions inherit from PROJECT (declared inheritable), matching the spec's example. */
    @Test
    void inheritableAction_inheritsFromParentGrant() {
        ResourceRef agent = ResourceRef.of("agent", "a1");
        Permission agentRead = new Permission("agent", "read");

        dev.tsk.auth.core.authz.resource.TskResourceRegistry registry = new dev.tsk.auth.core.authz.resource.TskResourceRegistry();
        registry.register(new dev.tsk.auth.core.authz.resource.ResourceDescriptor(
                "agent", Object.class, "id", List.of("read", "execute"), "project", Set.of("read"), List.of()));

        rolePermissionPort.define("PROJECT_ADMIN", agentRead);
        relationshipPort.seed(ALICE, PROJECT_X, "PROJECT_ADMIN");
        scopeHierarchyPort.parents.put(agent, PROJECT_X);

        AuthorizationDecision decision = engineWithRegistry(registry).authorize(ctxFor(agent, agentRead));
        assertThat(decision.allowed()).isTrue();
    }
}
