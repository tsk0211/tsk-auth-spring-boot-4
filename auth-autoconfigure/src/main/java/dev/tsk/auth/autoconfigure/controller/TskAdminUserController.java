package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.core.audit.AuditChange;
import dev.tsk.auth.core.audit.AuditDetail;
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
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.core.port.SessionStore;
import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.spring.authorize.Authorize;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Admin user-management API. Lives in the module so every consumer gets it.
 *
 *   GET    /admin/users                       — paged list (?page=&size=&q=)
 *   GET    /admin/metadata                     — assignable roles + known permissions
 *   POST   /admin/roles                       — define a new role + its permission bundle
 *   POST   /admin/users/{id}/relationships     — grant a role, optionally scoped to a resource
 *   DELETE /admin/users/{id}/relationships/{relationshipId} — revoke a relationship
 *   PUT    /admin/users/{id}/status            — ACTIVE | SUSPENDED (ACTIVE also unlocks a locked account)
 *
 * Coarse access to this whole path is enforced by the security chain via the
 * {@code identity:user-read} GLOBAL-scope permission (see AuthSecurityAutoConfiguration). The
 * relationship-mutating endpoints additionally dogfood {@code @Authorize("identity:role-assign")}
 * — a genuine, permission-driven check via the {@link dev.tsk.auth.core.authz.engine.PolicyEngine}
 * rather than the old rank-based {@code canManage}/{@code canAssign} comparisons, which don't
 * exist in this model: a role is just a name + a permission bundle, never ranked against another.
 */
@RestController
public class TskAdminUserController implements AdminUserApi {

    public void setTokenCutoffPolicy(dev.tsk.auth.autoconfigure.security.TokenCutoffPolicy policy) {
        accountActions.setTokenCutoffPolicy(policy != null ? policy : dev.tsk.auth.autoconfigure.security.TokenCutoffPolicy.off());
    }

    /** Setting a locked account back to ACTIVE unlocks it through this lock (and clears its failure count). */
    public void setAccountLock(dev.tsk.auth.core.lock.AccountLock lock) { accountActions.setAccountLock(lock); }


    private final UserStore userStore;
    private final RelationshipPort relationshipPort;
    private final RolePermissionPort rolePermissionPort;
    private final DelegationGuard delegationGuard;
    private final AuthEventPublisher events;
    private final AdminRankRules rank;
    private final AdminUserViews views;
    private final AdminResponses responses;
    private final AdminRoleCreator roleCreator;
    private final AdminAccountActions accountActions;

    /** The most users one page of the admin list returns, whatever {@code size} asks for. */
    static final int MAX_PAGE_SIZE = 100;


    public TskAdminUserController(UserStore userStore,
                                RelationshipPort relationshipPort,
                                RolePermissionPort rolePermissionPort,
                                SessionStore sessionStore,
                                PolicyEngine policyEngine,
                                DelegationGuard delegationGuard,
                                AuthEventPublisher events,
                                dev.tsk.auth.core.account.SignInMethods signInMethods) {
        this.userStore = userStore;
        this.relationshipPort = relationshipPort;
        this.rolePermissionPort = rolePermissionPort;
        this.delegationGuard = delegationGuard;
        this.events = events;
        this.rank = new AdminRankRules(relationshipPort, rolePermissionPort, delegationGuard);
        this.views = new AdminUserViews(relationshipPort, rolePermissionPort, signInMethods);
        this.responses = new AdminResponses(events);
        this.accountActions = new AdminAccountActions(userStore, relationshipPort, sessionStore, delegationGuard, events,
                rank, views, responses);
        this.roleCreator = new AdminRoleCreator(rolePermissionPort, 
                // Required so this bean only activates when a real engine is wired (fail-closed: no silent no-op admin API
                // if the engine somehow isn't configured). AdminRoleCreator uses it for its own-permission check.
                java.util.Objects.requireNonNull(policyEngine, "policyEngine"), events, responses);
    }

    public void setUserFieldBinder(dev.tsk.auth.autoconfigure.user.UserFieldBinder fieldBinder) {
        views.setUserFieldBinder(fieldBinder);
    }

    // ── Metadata ──────────────────────────────────────────────────────────────

    @Override
    @Authorize("identity:user-read")
    public Map<String, Object> metadata() {
        List<String> assignableRoles = new ArrayList<>(rolePermissionPort.allRoles());
        assignableRoles.remove(AdminRankRules.OWNER_ROLE);
        List<String> permissions = new ArrayList<>();
        for (Permission p : rolePermissionPort.allPermissions()) permissions.add(p.toString());
        return Map.of("roles", assignableRoles, "permissions", permissions);
    }

    // ── Role definition ─────────────────────────────────────────────────────────

    @Override
    @Authorize("identity:role-assign")
    public ResponseEntity<?> createRole(@Valid @RequestBody CreateRoleRequest req, Authentication auth) {
        return roleCreator.create(req, auth);
    }

    // ── List ──────────────────────────────────────────────────────────────────

    @Override
    @Authorize("identity:user-read")
    public Map<String, Object> list(@RequestParam(name = "page", defaultValue = "0") int page,
                                    @RequestParam(name = "size", defaultValue = "20") int size,
                                    @RequestParam(name = "q", required = false) String q) {
        // size=1000000 would load the whole user table (and its relationships) in one request
        PageResult<BaseUser> result = userStore.findAll(page, Math.min(size, MAX_PAGE_SIZE), q);
        // Personal data was read: record who looked, and what they searched for
        org.springframework.security.core.Authentication viewer = org.springframework.security.core.context.SecurityContextHolder.getContext().getAuthentication();
        Map<String, String> viewMeta = new LinkedHashMap<>();
        if (q != null && !q.isBlank()) viewMeta.put("query", q.length() > 100 ? q.substring(0, 100) : q);
        viewMeta.put("page", String.valueOf(page));
        viewMeta.put("returned", String.valueOf(result.items().size()));
        events.publish(AuthEvent.of(EventType.USERS_VIEWED, viewer != null ? viewer.getName() : null, "ADMIN", null, null, true, viewMeta));
        List<Map<String, Object>> items = new ArrayList<>();
        for (BaseUser u : result.items()) items.add(views.toDto(u));
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("items", items);
        body.put("page", result.page());
        body.put("size", result.size());
        body.put("total", result.total());
        body.put("totalPages", result.totalPages());
        return body;
    }

    // ── Relationships (role grant/revoke, RBAC+ReBAC in one) ───────────────────

    @Override
    @Authorize("identity:role-assign")
    public ResponseEntity<?> grantRelationship(String id,
                                               @Valid @RequestBody RelationshipRequest req,
                                               Authentication auth) {
        BaseUser target = userStore.findById(id).orElse(null);
        if (target == null) return AdminResponses.notFound();
        if (AdminRankRules.isSelf(id, auth)) return responses.deny("grantRelationship", id, auth, "You cannot grant yourself a role");
        if (req.isDeny() && rank.isPlatformOwner(id)) return responses.deny("grantRelationship", id, auth, AdminRankRules.OWNER_UNTOUCHABLE);

        String role = req.getRole();
        if (!rolePermissionPort.allRoles().contains(role)) return AdminResponses.badRequest("Unknown role: " + role);
        if (AdminRankRules.OWNER_ROLE.equals(role)) {
            return responses.deny("grantRelationship", id, auth, "OWNER cannot be assigned through this API. Ownership is established once via startup configuration (tsk.auth.bootstrap.owner.*) and cannot be transferred here.");
        }

        // If resourceType is provided, resourceId must also be provided
        if (req.getResourceType() != null && !req.getResourceType().isBlank() &&
            (req.getResourceId() == null || req.getResourceId().isBlank())) {
            return AdminResponses.badRequest("resourceId is required when resourceType is provided");
        }

        ResourceRef resource = (req.getResourceType() != null && !req.getResourceType().isBlank())
                ? ResourceRef.of(req.getResourceType(), req.getResourceId())
                : ResourceRef.global();

        String actor = auth != null ? auth.getName() : null;

        // Delegation boundary: holding identity:role-assign lets you call this endpoint at all,
        // but must not by itself let you grant a role broader than what you yourself hold at this
        // scope (or an ancestor of it) — otherwise any role-assigning admin could mint themselves
        // (via a second user) an equal-or-higher privileged account than their own. Applied to
        // DENY assignments too, deliberately conservative: it also stops a role-assigning admin
        // from locking another user out of a scope the admin has no standing in themselves.
        if (actor == null || !delegationGuard.canDelegate(PrincipalRef.user(actor), role, resource)) {
            return responses.deny("grantRelationship", id, auth, "You cannot grant a role that exceeds your own effective access at this scope");
        }

        // A DENY overrides every grant, so it is a weapon against the target, not a gift. Holding the denied role
        // yourself is not enough: an ADMIN holds every permission of the ADMIN role, so without this check it could deny
        // that role to the OWNER, who then could not use identity:role-assign again nor revoke the denial (revoking your
        // own relationship is refused). Same rule as setStatus: no acting against a user whose global access exceeds
        // your own.
        // Denying a peer is refused too: a Project Manager cannot lock another Project Manager out.
        if (req.isDeny() && rank.hasGlobalStanding(id) && !rank.outranks(actor, id)) {
            return responses.deny("grantRelationship", id, auth, AdminRankRules.notAbove("deny"));
        }

        String effect = req.isDeny() ? Relationship.EFFECT_DENY : Relationship.EFFECT_ALLOW;
        Relationship relationship = relationshipPort.grant(PrincipalRef.user(id), resource, role, actor, effect);

        events.publish(AuthEvent.of(EventType.ROLE_ASSIGNED, id, "ADMIN", null, null, true,
                Map.of("role", role, "effect", effect,
                        "resource", resource.resourceType() + ":" + resource.resourceId(),
                        "relationshipId", relationship.id(),
                        "by", actor == null ? "" : actor))
                .withDetail(new AuditDetail(actor, null, null, "user", id,
                        AdminRankRules.scopeOf(resource), List.of(new AuditChange("role", null, role + " (" + effect + ")")))));

        Map<String, Object> dto = new LinkedHashMap<>();
        dto.put("id", relationship.id());
        dto.put("role", relationship.role());
        dto.put("resourceType", resource.resourceType());
        dto.put("resourceId", resource.resourceId());
        return ResponseEntity.ok(dto);
    }

    @Override
    @Authorize("identity:role-assign")
    public ResponseEntity<?> revokeRelationship(String id,
                                                String relationshipId,
                                                Authentication auth) {
        BaseUser target = userStore.findById(id).orElse(null);
        if (target == null) return AdminResponses.notFound();
        if (AdminRankRules.isSelf(id, auth)) return responses.deny("revokeRelationship", id, auth, "You cannot revoke your own role");
        if (rank.isPlatformOwner(id)) return responses.deny("revokeRelationship", id, auth, AdminRankRules.OWNER_UNTOUCHABLE);

        Relationship toRevoke = relationshipPort.findBySubject(PrincipalRef.user(id)).stream()
                .filter(r -> r.id().equals(relationshipId))
                .findFirst().orElse(null);
        if (toRevoke == null) return AdminResponses.notFound();

        String revokeActor = auth != null ? auth.getName() : null;
        // Same delegation boundary as granting: revoking a relationship you couldn't have granted
        // yourself would let a narrowly-scoped admin strip access from users outside their own reach.
        if (revokeActor == null || !delegationGuard.canDelegate(PrincipalRef.user(revokeActor), toRevoke.role(), toRevoke.resource())) {
            return responses.deny("revokeRelationship", id, auth, "You cannot revoke a role that exceeds your own effective access at this scope");
        }

        // Stripping a global role from a peer is a demotion by someone of the same rank: refused like the other actions on peers.
        if (ResourceRef.global().equals(toRevoke.resource()) && rank.hasGlobalStanding(id) && !rank.outranks(revokeActor, id)) {
            return responses.deny("revokeRelationship", id, auth, AdminRankRules.notAbove("revoke a role from"));
        }

        relationshipPort.revoke(relationshipId);

        events.publish(AuthEvent.of(EventType.ROLE_REMOVED, id, "ADMIN", null, null, true,
                Map.of("relationshipId", relationshipId, "role", toRevoke.role(), "effect", toRevoke.effect(),
                        "resource", toRevoke.resource().resourceType() + ":" + toRevoke.resource().resourceId(),
                        "by", revokeActor))
                .withDetail(new AuditDetail(revokeActor, null, null, "user", id, AdminRankRules.scopeOf(toRevoke.resource()),
                        List.of(new AuditChange("role", toRevoke.role() + " (" + toRevoke.effect() + ")", null)))));

        return ResponseEntity.ok(views.toDto(target));
    }

    // ── Status ──────────────────────────────────────────────────────────────────

    @Override
    @Authorize("identity:user-disable")
    public ResponseEntity<?> setStatus(String id,
                                       @Valid @RequestBody StatusRequest req,
                                       Authentication auth) {
        return accountActions.setStatus(id, req, auth);
    }

    // ── Delete ──────────────────────────────────────────────────────────────────

    /**
     * Soft-deletes a user: sets status to DELETED and revokes every session. The user row
     * itself is retained (UserStore has no hard-delete capability, and a soft delete keeps
     * an audit trail) — DELETED accounts fail BaseUser#isActive() and so can no longer log in.
     *
     * The platform OWNER cannot be deleted through this endpoint: OwnerBootstrap enforces a
     * single-owner invariant using the GLOBAL/OWNER relationship, which a soft delete would
     * leave in place — a deleted-but-still-"owning" account would permanently block the
     * bootstrap from ever recognizing a working owner again.
     */
    @Override
    @Authorize("identity:user-delete")
    public ResponseEntity<?> deleteUser(String id, Authentication auth) {
        return accountActions.delete(id, auth);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────



}
