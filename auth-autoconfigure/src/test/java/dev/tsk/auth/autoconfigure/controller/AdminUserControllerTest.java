package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.core.authz.engine.AuthorizationDecision;
import dev.tsk.auth.core.authz.engine.DelegationGuard;
import dev.tsk.auth.core.authz.engine.PolicyEngine;
import dev.tsk.auth.core.authz.rbac.Permission;
import dev.tsk.auth.core.authz.rbac.RolePermissionPort;
import dev.tsk.auth.core.authz.rebac.PrincipalRef;
import dev.tsk.auth.core.authz.rebac.Relationship;
import dev.tsk.auth.core.authz.rebac.RelationshipPort;
import dev.tsk.auth.core.authz.rebac.ResourceRef;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.PageResult;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.SessionStore;
import dev.tsk.auth.core.port.UserStore;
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
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Exercises {@link TskAdminUserController}'s own logic directly (this is a plain unit test, not a
 * Spring context, so it does not exercise the {@code @Authorize} AOP enforcement itself — that's
 * covered by {@code AuthorizeAspectTest} in auth-spring). Focuses on the relationship-management
 * endpoints replacing the old rank-based canManage/canAssign checks.
 */
class AdminUserControllerTest {

    static class FakeRelationshipPort implements RelationshipPort {
        final Map<String, Set<Relationship>> byKey = new HashMap<>();
        String lastRevokedId;
        private String key(PrincipalRef s, ResourceRef r) { return s.principalId() + "|" + r.resourceType() + ":" + r.resourceId(); }

        @Override public Set<Relationship> findBySubject(PrincipalRef subject) {
            Set<Relationship> out = new HashSet<>();
            String prefix = subject.principalId() + "|";
            byKey.forEach((k, v) -> { if (k.startsWith(prefix)) out.addAll(v); });
            return out;
        }
        @Override public Set<Relationship> findBySubjectAndResource(PrincipalRef subject, ResourceRef resource) {
            return byKey.getOrDefault(key(subject, resource), Set.of());
        }
        @Override public Set<Relationship> findByResourceAndRole(ResourceRef resource, String role) {
            Set<Relationship> out = new HashSet<>();
            byKey.values().forEach(set -> set.stream()
                    .filter(r -> r.resource().equals(resource) && r.role().equals(role)).forEach(out::add));
            return out;
        }
        @Override public Relationship grant(PrincipalRef subject, ResourceRef resource, String role, String grantedBy) {
            return grant(subject, resource, role, grantedBy, Relationship.EFFECT_ALLOW);
        }
        @Override public Relationship grant(PrincipalRef subject, ResourceRef resource, String role, String grantedBy, String effect) {
            Relationship r = new Relationship("rel-1", subject, resource, role, Instant.now(), grantedBy, effect, Relationship.STATUS_ACTIVE);
            byKey.computeIfAbsent(key(subject, resource), k -> new HashSet<>()).add(r);
            return r;
        }
        @Override public void revoke(String relationshipId) { lastRevokedId = relationshipId; }
    }

    static class FakeRolePermissionPort implements RolePermissionPort {
        final Map<String, Set<Permission>> perms = new HashMap<>();
        void define(String role, Permission... p) { perms.put(role, Set.of(p)); }
        @Override public Set<String> allRoles() { return perms.keySet(); }
        @Override public Set<Permission> allPermissions() {
            Set<Permission> all = new HashSet<>();
            perms.values().forEach(all::addAll);
            return all;
        }
        @Override public Set<Permission> permissionsForRole(String role) { return perms.getOrDefault(role, Set.of()); }
        @Override public void defineRole(String role) { perms.putIfAbsent(role, Set.of()); }
        @Override public void assign(String role, Permission permission) {}
        @Override public void revoke(String role, Permission permission) {}
    }

    private UserStore userStore;
    private FakeRelationshipPort relationshipPort;
    private FakeRolePermissionPort rolePermissionPort;
    private SessionStore sessionStore;
    private AuthEventPublisher events;
    private DelegationGuard delegationGuard;
    private PolicyEngine policyEngine;
    private TskAdminUserController controller;

    private BaseUser target;
    private Authentication adminAuth;

    @BeforeEach
    void setUp() {
        userStore = mock(UserStore.class);
        relationshipPort = new FakeRelationshipPort();
        rolePermissionPort = new FakeRolePermissionPort();
        rolePermissionPort.define("OWNER", new Permission("system", "ownership"));
        rolePermissionPort.define("ADMIN", new Permission("identity", "user-read"));
        rolePermissionPort.define("USER", new Permission("data", "read"));
        sessionStore = mock(SessionStore.class);
        events = mock(AuthEventPublisher.class);
        policyEngine = mock(PolicyEngine.class);
        // Default: the actor holds every permission it's asked about — createRole tests that need
        // the opposite (the actor doesn't hold a bundled permission) stub a specific denial.
        when(policyEngine.authorize(org.mockito.ArgumentMatchers.any())).thenReturn(AuthorizationDecision.allow());
        delegationGuard = mock(DelegationGuard.class);
        // Default: the actor may delegate anything — individual tests override to prove the
        // opposite (unauthorized delegation must be blocked).
        when(delegationGuard.canDelegate(org.mockito.ArgumentMatchers.any(),
                org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any())).thenReturn(true);

        controller = new TskAdminUserController(userStore, relationshipPort, rolePermissionPort,
                sessionStore, policyEngine, delegationGuard, events,
                new dev.tsk.auth.core.account.SignInMethods(null, null));

        target = new BaseUser();
        target.setId("user-2");
        target.setEmail("target@example.com");
        when(userStore.findById("user-2")).thenReturn(Optional.of(target));
        when(userStore.findById("missing")).thenReturn(Optional.empty());

        adminAuth = new UsernamePasswordAuthenticationToken("actor-admin", null, List.of());
    }

    @Test
    void meta_excludesOwnerFromAssignableRoles() {
        Map<String, Object> meta = controller.metadata();
        @SuppressWarnings("unchecked")
        List<String> roles = (List<String>) meta.get("roles");
        assertThat(roles).doesNotContain("OWNER").contains("ADMIN", "USER");
    }

    @Test
    void createRole_definesRoleWithRequestedPermissions() {
        AdminUserApi.CreateRoleRequest req = new AdminUserApi.CreateRoleRequest();
        req.setName("store_manager");
        req.setPermissions(List.of("identity:user-read"));

        ResponseEntity<?> resp = controller.createRole(req, adminAuth);

        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(rolePermissionPort.allRoles()).contains("STORE_MANAGER");
        verify(events).publish(org.mockito.ArgumentMatchers.any());
    }

    @Test
    void createRole_rejectsInvalidName() {
        AdminUserApi.CreateRoleRequest req = new AdminUserApi.CreateRoleRequest();
        req.setName("1nvalid name!");
        ResponseEntity<?> resp = controller.createRole(req, adminAuth);
        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
    }

    @Test
    void createRole_rejectsOwner() {
        AdminUserApi.CreateRoleRequest req = new AdminUserApi.CreateRoleRequest();
        req.setName("OWNER");
        ResponseEntity<?> resp = controller.createRole(req, adminAuth);
        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
    }

    @Test
    void createRole_rejectsAlreadyExistingRole() {
        AdminUserApi.CreateRoleRequest req = new AdminUserApi.CreateRoleRequest();
        req.setName("ADMIN");
        ResponseEntity<?> resp = controller.createRole(req, adminAuth);
        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
    }

    @Test
    void createRole_rejectsUnknownPermission() {
        AdminUserApi.CreateRoleRequest req = new AdminUserApi.CreateRoleRequest();
        req.setName("STORE_MANAGER");
        req.setPermissions(List.of("nonexistent:action"));
        ResponseEntity<?> resp = controller.createRole(req, adminAuth);
        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(rolePermissionPort.allRoles()).doesNotContain("STORE_MANAGER");
    }

    @Test
    void createRole_rejectsPermissionTheActorDoesNotHoldThemselves() {
        rolePermissionPort.define("BILLING_ADMIN", new Permission("billing", "manage"));
        when(policyEngine.authorize(org.mockito.ArgumentMatchers.any())).thenReturn(AuthorizationDecision.deny("NO_ROLE_PERMISSION"));

        AdminUserApi.CreateRoleRequest req = new AdminUserApi.CreateRoleRequest();
        req.setName("STORE_MANAGER");
        req.setPermissions(List.of("billing:manage"));

        ResponseEntity<?> resp = controller.createRole(req, adminAuth);

        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
        // Rejected before defineRole() ever ran — no half-created role left behind.
        assertThat(rolePermissionPort.allRoles()).doesNotContain("STORE_MANAGER");
    }

    @Test
    void grantRelationship_unknownRole_badRequest() {
        AdminUserApi.RelationshipRequest req = new AdminUserApi.RelationshipRequest();
        req.setRole("NOPE");
        ResponseEntity<?> resp = controller.grantRelationship("user-2", req, adminAuth);
        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
    }

    @Test
    void grantRelationship_ownerRole_forbidden() {
        AdminUserApi.RelationshipRequest req = new AdminUserApi.RelationshipRequest();
        req.setRole("OWNER");
        ResponseEntity<?> resp = controller.grantRelationship("user-2", req, adminAuth);
        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
    }

    @Test
    void grantRelationship_globalScopeByDefault() {
        AdminUserApi.RelationshipRequest req = new AdminUserApi.RelationshipRequest();
        req.setRole("ADMIN");
        ResponseEntity<?> resp = controller.grantRelationship("user-2", req, adminAuth);

        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.OK);
        Set<Relationship> granted = relationshipPort.findBySubjectAndResource(PrincipalRef.user("user-2"), ResourceRef.global());
        assertThat(granted).hasSize(1);
        assertThat(granted.iterator().next().role()).isEqualTo("ADMIN");
        verify(events).publish(org.mockito.ArgumentMatchers.any());
    }

    @Test
    void grantRelationship_resourceScoped() {
        AdminUserApi.RelationshipRequest req = new AdminUserApi.RelationshipRequest();
        req.setRole("USER");
        req.setResourceType("project");
        req.setResourceId("px");
        controller.grantRelationship("user-2", req, adminAuth);

        Set<Relationship> granted = relationshipPort.findBySubjectAndResource(
                PrincipalRef.user("user-2"), ResourceRef.of("project", "px"));
        assertThat(granted).hasSize(1);
    }

    @Test
    void grantRelationship_self_forbidden() {
        AdminUserApi.RelationshipRequest req = new AdminUserApi.RelationshipRequest();
        req.setRole("ADMIN");
        Authentication selfAuth = new UsernamePasswordAuthenticationToken("user-2", null, List.of());
        ResponseEntity<?> resp = controller.grantRelationship("user-2", req, selfAuth);
        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
    }

    @Test
    void grantRelationship_userNotFound_404() {
        AdminUserApi.RelationshipRequest req = new AdminUserApi.RelationshipRequest();
        req.setRole("ADMIN");
        ResponseEntity<?> resp = controller.grantRelationship("missing", req, adminAuth);
        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.NOT_FOUND);
    }

    @Test
    void revokeRelationship_delegatesToStore() {
        relationshipPort.grant(PrincipalRef.user("user-2"), ResourceRef.global(), "USER", "seed");   // rel-1
        relationshipPort.grant(PrincipalRef.user("actor-admin"), ResourceRef.global(), "ADMIN", "seed");
        delegatesAccordingToRoles(java.util.Map.of(
                "actor-admin", java.util.Set.of("ADMIN", "USER"),
                "user-2", java.util.Set.of("USER")));
        controller.revokeRelationship("user-2", "rel-1", adminAuth);
        assertThat(relationshipPort.lastRevokedId).isEqualTo("rel-1");
    }

    @Test
    void revokeRelationship_unknownRelationshipId_404() {
        ResponseEntity<?> resp = controller.revokeRelationship("user-2", "does-not-exist", adminAuth);
        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.NOT_FOUND);
        assertThat(relationshipPort.lastRevokedId).isNull();
    }

    @Test
    void grantRelationship_unauthorizedDelegation_forbidden() {
        when(delegationGuard.canDelegate(org.mockito.ArgumentMatchers.any(),
                org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any())).thenReturn(false);

        AdminUserApi.RelationshipRequest req = new AdminUserApi.RelationshipRequest();
        req.setRole("ADMIN");
        ResponseEntity<?> resp = controller.grantRelationship("user-2", req, adminAuth);

        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
        assertThat(relationshipPort.findBySubjectAndResource(PrincipalRef.user("user-2"), ResourceRef.global())).isEmpty();
    }

    @Test
    void revokeRelationship_unauthorizedDelegation_forbidden() {
        relationshipPort.grant(PrincipalRef.user("user-2"), ResourceRef.global(), "ADMIN", "seed");
        when(delegationGuard.canDelegate(org.mockito.ArgumentMatchers.any(),
                org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any())).thenReturn(false);

        ResponseEntity<?> resp = controller.revokeRelationship("user-2", "rel-1", adminAuth);

        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
        assertThat(relationshipPort.lastRevokedId).isNull();
    }

    @Test
    void grantRelationship_denyEffect_persistsDenyRelationship() {
        AdminUserApi.RelationshipRequest req = new AdminUserApi.RelationshipRequest();
        req.setRole("USER");
        req.setDeny(true);
        ResponseEntity<?> resp = controller.grantRelationship("user-2", req, adminAuth);

        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.OK);
        Set<Relationship> granted = relationshipPort.findBySubjectAndResource(PrincipalRef.user("user-2"), ResourceRef.global());
        assertThat(granted).hasSize(1);
        assertThat(granted.iterator().next().isDeny()).isTrue();
    }

    @Test
    void theOwnerIsOutOfReachOfTheApi_noDeny_noRevoke_noSuspend_noDelete() {
        relationshipPort.grant(PrincipalRef.user("user-2"), ResourceRef.global(), "OWNER", "bootstrap");

        AdminUserApi.RelationshipRequest deny = new AdminUserApi.RelationshipRequest();
        deny.setRole("USER");
        deny.setDeny(true);
        assertThat(controller.grantRelationship("user-2", deny, adminAuth).getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);

        assertThat(controller.revokeRelationship("user-2", "rel-1", adminAuth).getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
        assertThat(relationshipPort.lastRevokedId).isNull();

        AdminUserApi.StatusRequest suspend = new AdminUserApi.StatusRequest();
        suspend.setStatus("SUSPENDED");
        assertThat(controller.setStatus("user-2", suspend, adminAuth).getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);

        assertThat(controller.deleteUser("user-2", adminAuth).getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
        verify(sessionStore, org.mockito.Mockito.never()).revokeAllByUserId("user-2");
    }

    // ── deleting needs a strictly higher level of access ──────────────────────

    private void holds(String userId, String role) {
        relationshipPort.grant(PrincipalRef.user(userId), ResourceRef.global(), role, "setup");
    }

    /** canDelegate(who, role) is true exactly when {@code who} holds a role whose permissions include everything {@code role} confers. */
    private void delegatesAccordingToRoles(java.util.Map<String, java.util.Set<String>> reach) {
        when(delegationGuard.canDelegate(org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.anyString(),
                org.mockito.ArgumentMatchers.any())).thenAnswer(inv -> {
            PrincipalRef who = inv.getArgument(0);
            String role = inv.getArgument(1);
            return reach.getOrDefault(who.principalId(), java.util.Set.of()).contains(role);
        });
    }

    @Test
    void aPeerCannotDeleteAPeer_aProjectManagerCannotDeleteAnotherProjectManager() {
        rolePermissionPort.define("PROJECT_MANAGER", new Permission("project", "manage"));
        holds("actor-admin", "PROJECT_MANAGER");
        holds("user-2", "PROJECT_MANAGER");
        delegatesAccordingToRoles(java.util.Map.of(
                "actor-admin", java.util.Set.of("PROJECT_MANAGER"),
                "user-2", java.util.Set.of("PROJECT_MANAGER")));

        ResponseEntity<?> resp = controller.deleteUser("user-2", adminAuth);

        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
        assertThat(String.valueOf(resp.getBody())).contains("equal to or greater");
        assertThat(target.isDeleted()).isFalse();
        verify(sessionStore, org.mockito.Mockito.never()).revokeAllByUserId("user-2");
    }

    @Test
    void someoneWithLessAccessCannotDeleteSomeoneWithMore() {
        holds("actor-admin", "USER");
        holds("user-2", "ADMIN");
        delegatesAccordingToRoles(java.util.Map.of(
                "actor-admin", java.util.Set.of("USER"),
                "user-2", java.util.Set.of("ADMIN", "USER")));

        assertThat(controller.deleteUser("user-2", adminAuth).getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
        assertThat(target.isDeleted()).isFalse();
    }

    @Test
    void differentButNotGreaterAccessIsNotEnoughEither() {
        rolePermissionPort.define("PROJECT_MANAGER", new Permission("project", "manage"));
        rolePermissionPort.define("BILLING", new Permission("billing", "manage"));
        holds("actor-admin", "PROJECT_MANAGER");
        holds("user-2", "BILLING");
        delegatesAccordingToRoles(java.util.Map.of(
                "actor-admin", java.util.Set.of("PROJECT_MANAGER"),
                "user-2", java.util.Set.of("BILLING")));

        assertThat(controller.deleteUser("user-2", adminAuth).getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
    }

    @Test
    void anAdminCanDeleteAnOrdinaryUserAndTheProjectManagerAboveThem() {
        rolePermissionPort.define("PROJECT_MANAGER", new Permission("project", "manage"));
        holds("actor-admin", "ADMIN");
        holds("actor-admin", "USER");
        holds("user-2", "PROJECT_MANAGER");
        holds("user-2", "USER");
        // the admin holds everything a project manager has and more; the project manager lacks the admin's role
        delegatesAccordingToRoles(java.util.Map.of(
                "actor-admin", java.util.Set.of("ADMIN", "USER", "PROJECT_MANAGER"),
                "user-2", java.util.Set.of("PROJECT_MANAGER", "USER")));

        assertThat(controller.deleteUser("user-2", adminAuth).getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(target.isDeleted()).isFalse();   // soft delete marks the status, see below
        assertThat(target.getStatus()).isEqualTo("DELETED");
        verify(sessionStore).revokeAllByUserId("user-2");
    }

    @Test
    void aRoleThatGrantsNothingGivesNoStanding() {
        rolePermissionPort.define("EMPTY_ROLE");
        holds("actor-admin", "ADMIN");
        holds("user-2", "EMPTY_ROLE");
        delegatesAccordingToRoles(java.util.Map.of("actor-admin", java.util.Set.of("ADMIN")));

        assertThat(controller.deleteUser("user-2", adminAuth).getStatusCode()).isEqualTo(HttpStatus.OK);
    }

    @Test
    void peersCannotDenySuspendRestoreOrStripEachOther() {
        holds("user-2", "ADMIN");        // rel-1
        holds("actor-admin", "ADMIN");
        delegatesAccordingToRoles(java.util.Map.of(
                "actor-admin", java.util.Set.of("ADMIN", "USER"),
                "user-2", java.util.Set.of("ADMIN", "USER")));

        AdminUserApi.RelationshipRequest deny = new AdminUserApi.RelationshipRequest();
        deny.setRole("USER");
        deny.setDeny(true);
        ResponseEntity<?> denied = controller.grantRelationship("user-2", deny, adminAuth);
        assertThat(denied.getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
        assertThat(String.valueOf(denied.getBody())).contains("equal to or greater");

        AdminUserApi.StatusRequest suspend = new AdminUserApi.StatusRequest();
        suspend.setStatus("SUSPENDED");
        assertThat(controller.setStatus("user-2", suspend, adminAuth).getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
        AdminUserApi.StatusRequest restore = new AdminUserApi.StatusRequest();
        restore.setStatus("ACTIVE");
        assertThat(controller.setStatus("user-2", restore, adminAuth).getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);

        assertThat(controller.revokeRelationship("user-2", "rel-1", adminAuth).getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
        assertThat(relationshipPort.lastRevokedId).isNull();
        verify(sessionStore, org.mockito.Mockito.never()).revokeAllByUserId("user-2");
        // each refusal is on the record
        verify(events, org.mockito.Mockito.atLeast(4)).publish(org.mockito.ArgumentMatchers.argThat(
                e -> e.type() == dev.tsk.auth.core.port.AuthEventPublisher.EventType.ADMIN_ACTION_DENIED));
    }

    @Test
    void aHigherRoleCanDenySuspendAndStripSomeoneBelow() {
        holds("user-2", "USER");         // rel-1
        holds("actor-admin", "ADMIN");
        delegatesAccordingToRoles(java.util.Map.of(
                "actor-admin", java.util.Set.of("ADMIN", "USER"),
                "user-2", java.util.Set.of("USER")));

        AdminUserApi.RelationshipRequest deny = new AdminUserApi.RelationshipRequest();
        deny.setRole("USER");
        deny.setDeny(true);
        assertThat(controller.grantRelationship("user-2", deny, adminAuth).getStatusCode()).isEqualTo(HttpStatus.OK);

        AdminUserApi.StatusRequest suspend = new AdminUserApi.StatusRequest();
        suspend.setStatus("SUSPENDED");
        assertThat(controller.setStatus("user-2", suspend, adminAuth).getStatusCode()).isEqualTo(HttpStatus.OK);

        assertThat(controller.revokeRelationship("user-2", "rel-1", adminAuth).getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(relationshipPort.lastRevokedId).isEqualTo("rel-1");
    }

    @Test
    void settingALockedAccountBackToActiveUnlocksItThroughTheAccountLock() {
        holds("user-2", "USER");
        holds("actor-admin", "ADMIN");
        delegatesAccordingToRoles(java.util.Map.of(
                "actor-admin", java.util.Set.of("ADMIN", "USER"),
                "user-2", java.util.Set.of("USER")));
        target.setStatus(dev.tsk.auth.core.lock.AccountLock.LOCKED_STATUS);
        dev.tsk.auth.core.lock.AccountLock lock = mock(dev.tsk.auth.core.lock.AccountLock.class);
        controller.setAccountLock(lock);
        AdminUserApi.StatusRequest restore = new AdminUserApi.StatusRequest();
        restore.setStatus("ACTIVE");

        assertThat(controller.setStatus("user-2", restore, adminAuth).getStatusCode()).isEqualTo(HttpStatus.OK);

        verify(lock).unlock("user-2");   // clears the failure count and publishes ACCOUNT_UNLOCKED
        assertThat(target.getStatus()).isEqualTo("ACTIVE");
    }

    @Test
    void suspendingNeverUnlocks() {
        holds("user-2", "USER");
        holds("actor-admin", "ADMIN");
        delegatesAccordingToRoles(java.util.Map.of(
                "actor-admin", java.util.Set.of("ADMIN", "USER"),
                "user-2", java.util.Set.of("USER")));
        target.setStatus(dev.tsk.auth.core.lock.AccountLock.LOCKED_STATUS);
        dev.tsk.auth.core.lock.AccountLock lock = mock(dev.tsk.auth.core.lock.AccountLock.class);
        controller.setAccountLock(lock);
        AdminUserApi.StatusRequest suspend = new AdminUserApi.StatusRequest();
        suspend.setStatus("SUSPENDED");

        controller.setStatus("user-2", suspend, adminAuth);

        org.mockito.Mockito.verifyNoInteractions(lock);
        assertThat(target.getStatus()).isEqualTo("SUSPENDED");
    }

    @Test
    void theAuditEntriesNameTheActorTheSubjectAndWhatChanged() {
        holds("user-2", "USER");
        holds("actor-admin", "ADMIN");
        delegatesAccordingToRoles(java.util.Map.of(
                "actor-admin", java.util.Set.of("ADMIN", "USER"),
                "user-2", java.util.Set.of("USER")));
        AdminUserApi.StatusRequest suspend = new AdminUserApi.StatusRequest();
        suspend.setStatus("SUSPENDED");

        controller.setStatus("user-2", suspend, adminAuth);

        org.mockito.ArgumentCaptor<dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent> e =
                org.mockito.ArgumentCaptor.forClass(dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent.class);
        verify(events).publish(e.capture());
        dev.tsk.auth.core.audit.AuditDetail detail = e.getValue().detail();
        assertThat(detail.actorId()).isEqualTo("actor-admin");
        assertThat(detail.action()).as("the name is derived from the event: user.suspended").isNull();
        assertThat(detail.subjectType()).isEqualTo("user");
        assertThat(detail.subjectId()).isEqualTo("user-2");
        assertThat(detail.changes()).containsExactly(new dev.tsk.auth.core.audit.AuditChange("status", "ACTIVE", "SUSPENDED"));
    }

    @Test
    void list_capsThePageSize() {
        when(userStore.findAll(0, TskAdminUserController.MAX_PAGE_SIZE, null))
                .thenReturn(new PageResult<>(List.of(), 0, TskAdminUserController.MAX_PAGE_SIZE, 0));

        controller.list(0, 1_000_000, null);

        verify(userStore).findAll(0, TskAdminUserController.MAX_PAGE_SIZE, null);
    }

    @Test
    void grantRelationship_denyAgainstAUserWhoseAccessExceedsTheActors_forbidden() {
        // target holds OWNER globally; the actor can delegate ADMIN and USER but not OWNER
        relationshipPort.grant(PrincipalRef.user("user-2"), ResourceRef.global(), "OWNER", "bootstrap");
        when(delegationGuard.canDelegate(org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.eq("OWNER"),
                org.mockito.ArgumentMatchers.any())).thenReturn(false);

        AdminUserApi.RelationshipRequest req = new AdminUserApi.RelationshipRequest();
        req.setRole("ADMIN");           // the actor holds ADMIN, so the grant check alone would pass
        req.setDeny(true);
        ResponseEntity<?> resp = controller.grantRelationship("user-2", req, adminAuth);

        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
        assertThat(relationshipPort.findBySubjectAndResource(PrincipalRef.user("user-2"), ResourceRef.global()))
                .noneMatch(Relationship::isDeny);
    }

    @Test
    void grantRelationship_allowIsNotBlockedByTheTargetsHigherAccess() {
        // Granting is limited by what the actor holds, not by what the target already has
        relationshipPort.grant(PrincipalRef.user("user-2"), ResourceRef.global(), "OWNER", "bootstrap");
        when(delegationGuard.canDelegate(org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.eq("OWNER"),
                org.mockito.ArgumentMatchers.any())).thenReturn(false);

        AdminUserApi.RelationshipRequest req = new AdminUserApi.RelationshipRequest();
        req.setRole("USER");
        ResponseEntity<?> resp = controller.grantRelationship("user-2", req, adminAuth);

        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.OK);
    }

    @Test
    void setStatus_suspend_revokesAllSessions() {
        AdminUserApi.StatusRequest req = new AdminUserApi.StatusRequest();
        req.setStatus("SUSPENDED");
        ResponseEntity<?> resp = controller.setStatus("user-2", req, adminAuth);

        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(target.getStatus()).isEqualTo("SUSPENDED");
        verify(sessionStore).revokeAllByUserId("user-2");
    }

    @Test
    void setStatus_invalidValue_badRequest() {
        AdminUserApi.StatusRequest req = new AdminUserApi.StatusRequest();
        req.setStatus("DELETED");
        ResponseEntity<?> resp = controller.setStatus("user-2", req, adminAuth);
        assertThat(resp.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
    }

    @Test
    void list_returnsPagedDtosWithRelationshipsAndEffectivePermissions() {
        PageResult<BaseUser> page = new PageResult<>(List.of(target), 0, 20, 1);
        when(userStore.findAll(0, 20, null)).thenReturn(page);
        relationshipPort.grant(PrincipalRef.user("user-2"), ResourceRef.global(), "ADMIN", "seed");

        Map<String, Object> result = controller.list(0, 20, null);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> items = (List<Map<String, Object>>) result.get("items");
        assertThat(items).hasSize(1);
        @SuppressWarnings("unchecked")
        List<String> effectivePerms = (List<String>) items.get(0).get("effectivePermissions");
        assertThat(effectivePerms).contains("identity:user-read");
    }

    // ── a suspended or deleted user's already-issued access token must stop working at once ──

    private dev.tsk.auth.core.port.TokenCutoffStore wireCutoff() {
        dev.tsk.auth.core.port.TokenCutoffStore cutoffs = mock(dev.tsk.auth.core.port.TokenCutoffStore.class);
        controller.setTokenCutoffPolicy(new dev.tsk.auth.autoconfigure.security.TokenCutoffPolicy(cutoffs, java.time.Clock.systemUTC()));
        return cutoffs;
    }

    @Test
    void suspending_voidsTheUsersLiveAccessTokensNotJustTheirSessions() {
        var cutoffs = wireCutoff();
        AdminUserApi.StatusRequest req = new AdminUserApi.StatusRequest();
        req.setStatus("SUSPENDED");
        controller.setStatus("user-2", req, adminAuth);
        verify(sessionStore).revokeAllByUserId("user-2");
        verify(cutoffs).setCutoff(org.mockito.ArgumentMatchers.eq("user-2"), org.mockito.ArgumentMatchers.any());
    }

    @Test
    void reactivating_doesNotVoidAnything() {
        var cutoffs = wireCutoff();
        AdminUserApi.StatusRequest req = new AdminUserApi.StatusRequest();
        req.setStatus("ACTIVE");
        controller.setStatus("user-2", req, adminAuth);
        verify(cutoffs, org.mockito.Mockito.never()).setCutoff(org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any());
    }

    // ── the audit trail ───────────────────────────────────────────────────────

    private List<dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent> published() {
        org.mockito.ArgumentCaptor<dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent> c =
                org.mockito.ArgumentCaptor.forClass(dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent.class);
        org.mockito.Mockito.verify(events, org.mockito.Mockito.atLeast(0)).publish(c.capture());
        return c.getAllValues();
    }

    @Test
    void aRefusedDeleteIsAuditedWithWhoTriedWhatOnWhomAndWhy() {
        rolePermissionPort.define("PROJECT_MANAGER", new Permission("project", "manage"));
        holds("actor-admin", "PROJECT_MANAGER");
        holds("user-2", "PROJECT_MANAGER");
        delegatesAccordingToRoles(java.util.Map.of(
                "actor-admin", java.util.Set.of("PROJECT_MANAGER"), "user-2", java.util.Set.of("PROJECT_MANAGER")));

        controller.deleteUser("user-2", adminAuth);

        var denied = published().stream().filter(e -> e.type() == dev.tsk.auth.core.port.AuthEventPublisher.EventType.ADMIN_ACTION_DENIED).toList();
        assertThat(denied).hasSize(1);
        assertThat(denied.get(0).success()).isFalse();
        assertThat(denied.get(0).userId()).isEqualTo("user-2");
        assertThat(denied.get(0).metadata()).containsEntry("action", "deleteUser").containsEntry("by", "actor-admin")
                .containsKey("reason");
    }

    @Test
    void everyRefusalAgainstTheOwnerIsAudited() {
        relationshipPort.grant(PrincipalRef.user("user-2"), ResourceRef.global(), "OWNER", "bootstrap");
        AdminUserApi.RelationshipRequest deny = new AdminUserApi.RelationshipRequest();
        deny.setRole("USER");
        deny.setDeny(true);
        AdminUserApi.StatusRequest suspend = new AdminUserApi.StatusRequest();
        suspend.setStatus("SUSPENDED");

        controller.grantRelationship("user-2", deny, adminAuth);
        controller.revokeRelationship("user-2", "rel-1", adminAuth);
        controller.setStatus("user-2", suspend, adminAuth);
        controller.deleteUser("user-2", adminAuth);

        assertThat(published().stream().filter(e -> e.type() == dev.tsk.auth.core.port.AuthEventPublisher.EventType.ADMIN_ACTION_DENIED)
                .map(e -> e.metadata().get("action")).toList())
                .containsExactly("grantRelationship", "revokeRelationship", "setStatus", "deleteUser");
    }

    @Test
    void listingUsersIsAuditedBecauseItReadsPersonalData() {
        org.springframework.security.core.context.SecurityContextHolder.getContext().setAuthentication(adminAuth);
        try {
            when(userStore.findAll(0, 20, "alice")).thenReturn(new PageResult<>(List.of(), 0, 20, 0));

            controller.list(0, 20, "alice");

            var viewed = published().stream().filter(e -> e.type() == dev.tsk.auth.core.port.AuthEventPublisher.EventType.USERS_VIEWED).toList();
            assertThat(viewed).hasSize(1);
            assertThat(viewed.get(0).userId()).isEqualTo("actor-admin");
            assertThat(viewed.get(0).metadata()).containsEntry("query", "alice");
        } finally {
            org.springframework.security.core.context.SecurityContextHolder.clearContext();
        }
    }
}
