package dev.tsk.auth.autoconfigure.authz;

import dev.tsk.auth.core.authz.rbac.Permission;
import dev.tsk.auth.core.authz.rbac.RolePermissionPort;
import dev.tsk.auth.core.authz.rebac.PrincipalRef;
import dev.tsk.auth.core.authz.rebac.Relationship;
import dev.tsk.auth.core.authz.rebac.RelationshipPort;
import dev.tsk.auth.core.authz.rebac.ResourceRef;
import dev.tsk.auth.core.model.BaseUser;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Verifies {@link AuthorizationResolver} — computes only the GLOBAL-scope role/permission claims
 * embedded in a JWT (resource-scoped decisions go through the PolicyEngine at request time, not
 * through token claims).
 */
class AuthorizationResolverTest {

    static class FakeRelationshipPort implements RelationshipPort {
        // LinkedHashSet: effectiveRole() returns the first global role, so seed order must be stable.
        final Map<String, Set<Relationship>> byKey = new HashMap<>();
        private String key(PrincipalRef s, ResourceRef r) { return s.principalId() + "|" + r.resourceType() + ":" + r.resourceId(); }
        void seedGlobal(String userId, String role) {
            seedGlobal(userId, role, Relationship.EFFECT_ALLOW, Relationship.STATUS_ACTIVE);
        }
        void seedGlobal(String userId, String role, String effect, String status) {
            byKey.computeIfAbsent(key(PrincipalRef.user(userId), ResourceRef.global()), k -> new LinkedHashSet<>())
                    .add(new Relationship("r-" + role + "-" + effect + "-" + status, PrincipalRef.user(userId),
                            ResourceRef.global(), role, Instant.now(), "test", effect, status));
        }
        @Override public Set<Relationship> findBySubject(PrincipalRef subject) { return Set.of(); }
        @Override public Set<Relationship> findBySubjectAndResource(PrincipalRef subject, ResourceRef resource) {
            return byKey.getOrDefault(key(subject, resource), Set.of());
        }
        @Override public Set<Relationship> findByResourceAndRole(ResourceRef resource, String role) { return Set.of(); }
        @Override public Relationship grant(PrincipalRef subject, ResourceRef resource, String role, String grantedBy) { return null; }
        @Override public void revoke(String relationshipId) {}
    }

    static class FakeRolePermissionPort implements RolePermissionPort {
        final Map<String, Set<Permission>> perms = new HashMap<>();
        void define(String role, Permission... p) { perms.put(role, Set.of(p)); }
        @Override public Set<String> allRoles() { return perms.keySet(); }
        @Override public Set<Permission> allPermissions() { return Set.of(); }
        @Override public Set<Permission> permissionsForRole(String role) { return perms.getOrDefault(role, Set.of()); }
        @Override public void defineRole(String role) {}
        @Override public void assign(String role, Permission permission) {}
        @Override public void revoke(String role, Permission permission) {}
    }

    private BaseUser userWithId(String id) {
        BaseUser u = new BaseUser();
        u.setId(id);
        return u;
    }

    @Test
    void noGlobalRelationships_emptyRoleAndPermissions() {
        AuthorizationResolver resolver = new AuthorizationResolver(new FakeRelationshipPort(), new FakeRolePermissionPort());
        BaseUser user = userWithId("user-1");

        assertThat(resolver.effectiveRole(user)).isNull();
        assertThat(resolver.effectivePermissions(user)).isEmpty();
    }

    @Test
    void globalRelationship_resolvesRoleAndItsPermissions() {
        FakeRelationshipPort relationships = new FakeRelationshipPort();
        relationships.seedGlobal("user-1", "ADMIN");
        FakeRolePermissionPort rolePerms = new FakeRolePermissionPort();
        rolePerms.define("ADMIN", new Permission("identity", "user-read"), new Permission("data", "write"));

        AuthorizationResolver resolver = new AuthorizationResolver(relationships, rolePerms);
        BaseUser user = userWithId("user-1");

        assertThat(resolver.effectiveRole(user)).isEqualTo("ADMIN");
        assertThat(resolver.effectivePermissions(user)).containsExactlyInAnyOrder("identity:user-read", "data:write");
    }

    @Test
    void deprecatedTwoArgOverload_ignoresPassedRole_stillUnionsAllGlobalRoles() {
        FakeRelationshipPort relationships = new FakeRelationshipPort();
        relationships.seedGlobal("user-1", "ADMIN");
        FakeRolePermissionPort rolePerms = new FakeRolePermissionPort();
        rolePerms.define("ADMIN", new Permission("identity", "user-read"));

        AuthorizationResolver resolver = new AuthorizationResolver(relationships, rolePerms);
        BaseUser user = userWithId("user-1");

        List<String> perms = resolver.effectivePermissions(user, "SOME_OTHER_ROLE_STRING");
        assertThat(perms).containsExactly("identity:user-read");
    }

    // ── DENY-effect / revoked relationships must never become token claims ────────

    @Test
    void denyEffectGlobalRelationship_grantsNeitherRoleNorItsPermissions() {
        FakeRelationshipPort relationships = new FakeRelationshipPort();
        relationships.seedGlobal("user-1", "ADMIN", Relationship.EFFECT_DENY, Relationship.STATUS_ACTIVE);
        FakeRolePermissionPort rolePerms = new FakeRolePermissionPort();
        rolePerms.define("ADMIN", new Permission("identity", "user-read"));

        AuthorizationResolver resolver = new AuthorizationResolver(relationships, rolePerms);
        BaseUser user = userWithId("user-1");

        // A DENY assignment is a revocation. Emitting ROLE_ADMIN / identity:user-read here would
        // hand the user exactly the authority the DENY exists to take away.
        assertThat(resolver.globalRoles(user)).isEmpty();
        assertThat(resolver.effectiveRole(user)).isNull();
        assertThat(resolver.effectivePermissions(user)).isEmpty();
    }

    @Test
    void denyRoleSubtractsPermissionsAnotherAllowRoleGranted() {
        FakeRelationshipPort relationships = new FakeRelationshipPort();
        relationships.seedGlobal("user-1", "ADMIN");
        relationships.seedGlobal("user-1", "SUSPENDED", Relationship.EFFECT_DENY, Relationship.STATUS_ACTIVE);
        FakeRolePermissionPort rolePerms = new FakeRolePermissionPort();
        rolePerms.define("ADMIN", new Permission("identity", "user-read"), new Permission("data", "write"));
        rolePerms.define("SUSPENDED", new Permission("data", "write"));

        AuthorizationResolver resolver = new AuthorizationResolver(relationships, rolePerms);
        BaseUser user = userWithId("user-1");

        assertThat(resolver.globalRoles(user)).containsExactly("ADMIN");
        assertThat(resolver.effectivePermissions(user)).containsExactly("identity:user-read");
    }

    @Test
    void wildcardDenySubtractsEveryMatchingActionOnThatResource() {
        FakeRelationshipPort relationships = new FakeRelationshipPort();
        relationships.seedGlobal("user-1", "ADMIN");
        relationships.seedGlobal("user-1", "NO_DATA", Relationship.EFFECT_DENY, Relationship.STATUS_ACTIVE);
        FakeRolePermissionPort rolePerms = new FakeRolePermissionPort();
        rolePerms.define("ADMIN", new Permission("identity", "user-read"),
                new Permission("data", "read"), new Permission("data", "write"));
        rolePerms.define("NO_DATA", new Permission("data", "*"));

        AuthorizationResolver resolver = new AuthorizationResolver(relationships, rolePerms);

        // Mirrors EvaluationState#isDenied: an applicable wildcard DENY beats every ALLOW it covers.
        assertThat(resolver.effectivePermissions(userWithId("user-1")))
                .containsExactly("identity:user-read");
    }

    @Test
    void revokedRelationship_isIgnoredEvenIfThePortForgetsToFilterIt() {
        FakeRelationshipPort relationships = new FakeRelationshipPort();
        relationships.seedGlobal("user-1", "ADMIN", Relationship.EFFECT_ALLOW, Relationship.STATUS_REVOKED);
        FakeRolePermissionPort rolePerms = new FakeRolePermissionPort();
        rolePerms.define("ADMIN", new Permission("identity", "user-read"));

        AuthorizationResolver resolver = new AuthorizationResolver(relationships, rolePerms);
        BaseUser user = userWithId("user-1");

        assertThat(resolver.globalRoles(user)).isEmpty();
        assertThat(resolver.effectivePermissions(user)).isEmpty();
    }

    @Test
    void userWithNoId_returnsEmptyRatherThanThrowing() {
        AuthorizationResolver resolver = new AuthorizationResolver(new FakeRelationshipPort(), new FakeRolePermissionPort());
        assertThat(resolver.globalRoles(new BaseUser())).isEmpty();
    }
}
