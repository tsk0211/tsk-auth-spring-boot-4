package dev.tsk.auth.core.authz.engine;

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

/**
 * {@link DelegationGuard} enforces the "can actor A assign policy P to principal B at scope S?"
 * boundary: an actor may only delegate a role whose entire permission set they themselves are
 * authorized for, at the target scope or an ancestor of it — never more.
 */
class DelegationGuardTest {

    static class FakeRelationshipPort implements RelationshipPort {
        final Map<String, Set<Relationship>> byKey = new HashMap<>();
        final AtomicInteger idSeq = new AtomicInteger();

        private String key(PrincipalRef subject, ResourceRef resource) {
            return subject.principalId() + "|" + resource.resourceType() + ":" + resource.resourceId();
        }

        void seed(PrincipalRef subject, ResourceRef resource, String role) {
            byKey.computeIfAbsent(key(subject, resource), k -> new HashSet<>())
                    .add(new Relationship("r" + idSeq.incrementAndGet(), subject, resource, role, Instant.now(), "test"));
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

    static class FakeRolePermissionPort implements RolePermissionPort {
        final Map<String, Set<Permission>> rolePerms = new HashMap<>();
        void define(String role, Permission... permissions) { rolePerms.put(role, new HashSet<>(Set.of(permissions))); }
        @Override public Set<String> allRoles() { return rolePerms.keySet(); }
        @Override public Set<Permission> allPermissions() { Set<Permission> all = new HashSet<>(); rolePerms.values().forEach(all::addAll); return all; }
        @Override public Set<Permission> permissionsForRole(String role) { return rolePerms.getOrDefault(role, Set.of()); }
        @Override public void defineRole(String role) { rolePerms.putIfAbsent(role, new HashSet<>()); }
        @Override public void assign(String role, Permission permission) { rolePerms.computeIfAbsent(role, k -> new HashSet<>()).add(permission); }
        @Override public void revoke(String role, Permission permission) { rolePerms.getOrDefault(role, Set.of()).remove(permission); }
    }

    private FakeRelationshipPort relationshipPort;
    private FakeScopeHierarchyPort scopeHierarchyPort;
    private FakeRolePermissionPort rolePermissionPort;
    private DelegationGuard guard;

    private static final PrincipalRef ACTOR = PrincipalRef.user("actor-1");
    private static final ResourceRef PROJECT_X = ResourceRef.of("project", "px");
    private static final ResourceRef WORKSPACE_W = ResourceRef.of("workspace", "w1");
    private static final Permission PROJECT_READ = new Permission("project", "read");
    private static final Permission PROJECT_DELETE = new Permission("project", "delete");

    @BeforeEach
    void setUp() {
        relationshipPort = new FakeRelationshipPort();
        scopeHierarchyPort = new FakeScopeHierarchyPort();
        rolePermissionPort = new FakeRolePermissionPort();

        PolicyEngine engine = new TskPolicyEngine(List.of(
                new RbacRoleGrantRule(relationshipPort, scopeHierarchyPort, rolePermissionPort),
                new AbacConditionRule(new dev.tsk.auth.core.authz.PolicyPort() {
                    @Override public List<dev.tsk.auth.core.authz.Policy> policiesFor(Permission permission, String role) { return List.of(); }
                }, new dev.tsk.auth.core.authz.abac.NoOpAttributeSource(), new dev.tsk.auth.core.authz.abac.ConditionRegistry())
        ));
        guard = new DelegationGuard(engine, rolePermissionPort);
    }

    @Test
    void actorHoldingEquivalentRole_canDelegateIt() {
        rolePermissionPort.define("VIEWER", PROJECT_READ);
        relationshipPort.seed(ACTOR, PROJECT_X, "VIEWER");

        assertThat(guard.canDelegate(ACTOR, "VIEWER", PROJECT_X)).isTrue();
    }

    @Test
    void actorLackingAnyGrant_cannotDelegate() {
        rolePermissionPort.define("VIEWER", PROJECT_READ);

        assertThat(guard.canDelegate(ACTOR, "VIEWER", PROJECT_X)).isFalse();
    }

    /** The core escalation case: actor holds a narrower role but tries to grant a broader one. */
    @Test
    void actorCannotDelegateRoleBroaderThanTheirOwn() {
        rolePermissionPort.define("VIEWER", PROJECT_READ);
        rolePermissionPort.define("OWNER", PROJECT_READ, PROJECT_DELETE);
        relationshipPort.seed(ACTOR, PROJECT_X, "VIEWER");

        assertThat(guard.canDelegate(ACTOR, "OWNER", PROJECT_X)).isFalse();
    }

    @Test
    void actorWithNarrowerScopedGrant_cannotDelegateAtBroaderScope() {
        rolePermissionPort.define("ADMIN", PROJECT_READ);
        // Actor's grant is on a sibling workspace, not an ancestor of PROJECT_X.
        relationshipPort.seed(ACTOR, ResourceRef.of("workspace", "w2"), "ADMIN");
        scopeHierarchyPort.parents.put(PROJECT_X, WORKSPACE_W);

        assertThat(guard.canDelegate(ACTOR, "ADMIN", PROJECT_X)).isFalse();
    }

    @Test
    void actorWithAncestorScopedGrant_canDelegateAtDescendantScope() {
        rolePermissionPort.define("ADMIN", PROJECT_READ);
        relationshipPort.seed(ACTOR, WORKSPACE_W, "ADMIN");
        scopeHierarchyPort.parents.put(PROJECT_X, WORKSPACE_W);

        assertThat(guard.canDelegate(ACTOR, "ADMIN", PROJECT_X)).isTrue();
    }

    @Test
    void unknownRole_failsClosed() {
        assertThat(guard.canDelegate(ACTOR, "GHOST_ROLE", PROJECT_X)).isFalse();
    }
}
