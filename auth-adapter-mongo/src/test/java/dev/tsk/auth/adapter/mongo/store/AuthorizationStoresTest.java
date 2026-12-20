package dev.tsk.auth.adapter.mongo.store;

import dev.tsk.auth.adapter.mongo.entity.MongoPolicyAudit;
import dev.tsk.auth.core.authz.Policy;
import dev.tsk.auth.core.authz.rbac.Permission;
import dev.tsk.auth.core.authz.rebac.PrincipalRef;
import dev.tsk.auth.core.authz.rebac.Relationship;
import dev.tsk.auth.core.authz.rebac.ResourceRef;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;

import java.util.List;
import java.util.NoSuchElementException;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class AuthorizationStoresTest extends AbstractMongoStoreTest {

    private MongoRolePermissionStore roles;
    private MongoRelationshipStore relationships;
    private MongoPolicyStore policies;

    @BeforeEach
    void setUp() {
        roles = new MongoRolePermissionStore(mongo);
        relationships = new MongoRelationshipStore(mongo);
        policies = new MongoPolicyStore(mongo);
    }

    private static Permission perm(String s) { return Permission.parse(s); }

    // ── seed ──────────────────────────────────────────────────────────────────

    @Test
    void builtInRolesAndPermissionsAreSeededLikeTheJpaMigration() {
        assertEquals(Set.of("OWNER", "ADMIN", "USER", "VISITOR"), roles.allRoles());
        assertEquals(18, roles.allPermissions().size());
        assertEquals(18, roles.permissionsForRole("OWNER").size());

        Set<Permission> admin = roles.permissionsForRole("ADMIN");
        assertEquals(16, admin.size());
        assertFalse(admin.contains(perm("identity:admin-delete")));
        assertFalse(admin.contains(perm("system:ownership")));
        assertTrue(admin.contains(perm("system:config")));

        assertEquals(Set.of(perm("account:read"), perm("account:update"), perm("account:delete-self"),
                perm("data:read"), perm("data:write")), roles.permissionsForRole("USER"));
        assertEquals(Set.of(perm("account:read"), perm("data:read")), roles.permissionsForRole("VISITOR"));
    }

    @Test
    void seedRunsOnlyOnceSoLaterRoleEditsSurviveARestart() {
        roles.revoke("USER", perm("data:write"));
        roles.defineRole("CUSTOM");

        newInitializer(true).initialize(); // simulates the next app start

        assertFalse(roles.permissionsForRole("USER").contains(perm("data:write")));
        assertTrue(roles.allRoles().contains("CUSTOM"));
        assertEquals(5, roles.allRoles().size());
    }

    @Test
    void seedingCanBeDisabled() {
        mongo.getDb().drop();
        newInitializer(false).initialize();
        assertTrue(new MongoRolePermissionStore(mongo).allRoles().isEmpty());
    }

    // ── RBAC ──────────────────────────────────────────────────────────────────

    @Test
    void defineAssignRevokeAreIdempotent() {
        roles.defineRole("EDITOR");
        roles.defineRole("EDITOR");
        roles.assign("EDITOR", perm("project:read"));
        roles.assign("EDITOR", perm("project:read"));

        assertEquals(Set.of(perm("project:read")), roles.permissionsForRole("EDITOR"));
        assertTrue(roles.allPermissions().contains(perm("project:read"))); // assign defines the permission too

        roles.revoke("EDITOR", perm("project:read"));
        roles.revoke("EDITOR", perm("project:read")); // no-op
        assertTrue(roles.permissionsForRole("EDITOR").isEmpty());
    }

    @Test
    void assignDefinesAnUnknownRoleAndUnknownRolesGrantNothing() {
        roles.assign("BRAND_NEW", perm("thing:do"));
        assertTrue(roles.allRoles().contains("BRAND_NEW"));

        assertTrue(roles.permissionsForRole("NOPE").isEmpty());
        assertTrue(roles.permissionsForRole(null).isEmpty());
        assertTrue(roles.permissionsForRole(" ").isEmpty());
    }

    // ── ReBAC ─────────────────────────────────────────────────────────────────

    @Test
    void grantFindAndSoftRevoke() {
        PrincipalRef alice = PrincipalRef.user("alice");
        ResourceRef project = ResourceRef.of("project", "p1");

        Relationship granted = relationships.grant(alice, project, "USER", "admin-1");
        assertEquals(Relationship.EFFECT_ALLOW, granted.effect());
        assertEquals(Relationship.STATUS_ACTIVE, granted.status());

        Set<Relationship> bySubject = relationships.findBySubject(alice);
        assertEquals(1, bySubject.size());
        assertEquals(granted, bySubject.iterator().next()); // millisecond-truncated grantedAt round-trips exactly
        assertEquals(1, relationships.findBySubjectAndResource(alice, project).size());
        assertEquals(1, relationships.findByResourceAndRole(project, "USER").size());
        assertTrue(relationships.findBySubjectAndResource(alice, ResourceRef.of("project", "p2")).isEmpty());

        relationships.revoke(granted.id());
        assertTrue(relationships.findBySubject(alice).isEmpty());
        assertTrue(relationships.findBySubjectAndResource(alice, project).isEmpty());
        assertTrue(relationships.findByResourceAndRole(project, "USER").isEmpty());
        relationships.revoke(granted.id());   // idempotent
        relationships.revoke("does-not-exist"); // no-op, no throw
    }

    @Test
    void revokedRowIsKeptForAuditNotDeleted() {
        Relationship r = relationships.grant(PrincipalRef.user("a"), ResourceRef.global(), "OWNER", "system");
        relationships.revoke(r.id());
        assertEquals(1, mongo.count(new Query(Criteria.where("status").is("REVOKED")),
                dev.tsk.auth.adapter.mongo.entity.MongoRelationship.class));
    }

    @Test
    void denyAssignmentsAreStoredWithTheirEffect() {
        PrincipalRef bob = PrincipalRef.user("bob");
        relationships.grant(bob, ResourceRef.global(), "USER", "admin", Relationship.EFFECT_DENY);
        assertTrue(relationships.findBySubject(bob).iterator().next().isDeny());
    }

    @Test
    void grantingAnUndefinedRoleIsRejectedLikeTheJpaForeignKey() {
        assertThrows(IllegalArgumentException.class,
                () -> relationships.grant(PrincipalRef.user("a"), ResourceRef.global(), "GHOST", "x"));
    }

    @Test
    void findBySubjectAndResourceIsOrderedByGrantTime() throws InterruptedException {
        PrincipalRef a = PrincipalRef.user("a");
        ResourceRef res = ResourceRef.of("project", "p");
        Relationship first = relationships.grant(a, res, "USER", "x");
        Thread.sleep(5);
        Relationship second = relationships.grant(a, res, "VISITOR", "x");

        assertEquals(List.of(first, second), List.copyOf(relationships.findBySubjectAndResource(a, res)));
    }

    // ── ABAC policies ─────────────────────────────────────────────────────────

    @Test
    void draftIsNotEnforcedUntilPublished() {
        Policy draft = policies.createDraft("tenant-match", perm("data:read"), "USER",
                "actor.tenantId == resource.tenantId", "admin");

        assertEquals(Policy.DRAFT, draft.status());
        assertEquals(1, draft.version());
        assertTrue(policies.policiesFor(perm("data:read"), "USER").isEmpty());

        Policy published = policies.publish(draft.id(), "admin");
        assertEquals(Policy.ACTIVE, published.status());
        assertEquals(List.of("actor.tenantId == resource.tenantId"),
                policies.policiesFor(perm("data:read"), "USER").get(0).conditionExpressions());
    }

    @Test
    void publishingANewVersionDeprecatesThePreviousActiveOne() {
        Policy v1 = policies.createDraft("k", perm("data:read"), null, "a == b", "admin");
        policies.publish(v1.id(), "admin");
        Policy v2 = policies.createDraft("k", perm("data:read"), null, "a == c", "admin");
        assertEquals(2, v2.version());
        policies.publish(v2.id(), "admin");

        assertEquals(List.of(Policy.DEPRECATED, Policy.ACTIVE),
                policies.versionsFor("k").stream().map(Policy::status).toList());
        List<Policy> live = policies.policiesFor(perm("data:read"), "USER");
        assertEquals(1, live.size());
        assertEquals(v2.id(), live.get(0).id());
    }

    @Test
    void policiesForIncludesRoleSpecificAndRoleAgnosticButNotOtherRoles() {
        Policy agnostic = policies.createDraft("all", perm("data:read"), null, "x == y", "a");
        Policy userOnly = policies.createDraft("usr", perm("data:read"), "USER", "p == q", "a");
        Policy adminOnly = policies.createDraft("adm", perm("data:read"), "ADMIN", "m == n", "a");
        for (Policy p : List.of(agnostic, userOnly, adminOnly)) policies.publish(p.id(), "a");

        Set<String> ids = new java.util.HashSet<>();
        policies.policiesFor(perm("data:read"), "USER").forEach(p -> ids.add(p.id()));
        assertEquals(Set.of(agnostic.id(), userOnly.id()), ids);
        assertTrue(policies.policiesFor(perm("data:write"), "USER").isEmpty());
    }

    @Test
    void disabledIsTerminalAndRepublishingActiveIsANoOp() {
        Policy p = policies.createDraft("k", perm("data:read"), null, "a == b", "admin");
        policies.publish(p.id(), "admin");
        long auditAfterPublish = mongo.count(new Query(), MongoPolicyAudit.class);
        policies.publish(p.id(), "admin"); // already ACTIVE
        assertEquals(auditAfterPublish, mongo.count(new Query(), MongoPolicyAudit.class));

        assertEquals(Policy.DISABLED, policies.disable(p.id(), "admin").status());
        assertTrue(policies.policiesFor(perm("data:read"), "USER").isEmpty());
        assertEquals(Policy.DISABLED, policies.disable(p.id(), "admin").status()); // idempotent
        assertThrows(IllegalStateException.class, () -> policies.publish(p.id(), "admin"));
    }

    @Test
    void everyTransitionIsAudited() {
        Policy v1 = policies.createDraft("k", perm("data:read"), null, "a == b", "admin");
        policies.publish(v1.id(), "alice");
        Policy v2 = policies.createDraft("k", perm("data:read"), null, "a == c", "admin");
        policies.publish(v2.id(), "bob");
        policies.disable(v2.id(), "carol");

        List<MongoPolicyAudit> audit = mongo.find(new Query(Criteria.where("policyKey").is("k"))
                .with(org.springframework.data.domain.Sort.by("changedAt")), MongoPolicyAudit.class);
        // v1 DRAFT->ACTIVE, v1 ACTIVE->DEPRECATED, v2 DRAFT->ACTIVE, v2 ACTIVE->DISABLED
        assertEquals(4, audit.size());
        assertTrue(audit.stream().anyMatch(a -> a.policyId().equals(v1.id())
                && "ACTIVE".equals(a.fromStatus()) && "DEPRECATED".equals(a.toStatus()) && "bob".equals(a.changedBy())));
        assertTrue(audit.stream().anyMatch(a -> a.policyId().equals(v2.id())
                && "ACTIVE".equals(a.fromStatus()) && "DISABLED".equals(a.toStatus()) && "carol".equals(a.changedBy())));
    }

    @Test
    void findByIdAndUnknownIds() {
        Policy p = policies.createDraft(null, perm("data:read"), null, "a == b", "admin");
        assertTrue(p.policyKey().startsWith("PK")); // blank key gets a generated one
        assertEquals(p, policies.findById(p.id()).orElseThrow());
        assertTrue(policies.findById("nope").isEmpty());
        assertThrows(NoSuchElementException.class, () -> policies.publish("nope", "x"));
        assertThrows(NoSuchElementException.class, () -> policies.disable("nope", "x"));
    }

    @Test
    void draftsMustReferenceDefinedPermissionsAndRoles() {
        assertThrows(IllegalArgumentException.class,
                () -> policies.createDraft("k", perm("ghost:thing"), null, "a == b", "x"));
        assertThrows(IllegalArgumentException.class,
                () -> policies.createDraft("k", perm("data:read"), "GHOST", "a == b", "x"));
    }
}
