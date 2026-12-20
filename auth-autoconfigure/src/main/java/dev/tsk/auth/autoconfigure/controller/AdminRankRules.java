package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.core.authz.engine.DelegationGuard;
import dev.tsk.auth.core.authz.rbac.RolePermissionPort;
import dev.tsk.auth.core.authz.rebac.PrincipalRef;
import dev.tsk.auth.core.authz.rebac.Relationship;
import dev.tsk.auth.core.authz.rebac.RelationshipPort;
import dev.tsk.auth.core.authz.rebac.ResourceRef;

import org.springframework.security.core.Authentication;

import java.util.ArrayList;
import java.util.List;

/**
 * Who may act on whom in the admin API: the platform OWNER is out of reach, and an action against another administrator
 * needs strictly greater global access than theirs. Used by {@link TskAdminUserController}.
 */
final class AdminRankRules {

    /**
     * OWNER is never assignable through this API — there must be exactly one, set only via
     * {@link dev.tsk.auth.autoconfigure.bootstrap.OwnerBootstrap} at startup. Allowing it here
     * would let any OWNER-permitted caller mint a second OWNER relationship, breaking
     * {@code OwnerBootstrap}'s single-owner invariant check on the next restart.
     */
    static final String OWNER_ROLE = "OWNER";

    private final RelationshipPort relationshipPort;
    private final RolePermissionPort rolePermissionPort;
    private final DelegationGuard delegationGuard;

    AdminRankRules(RelationshipPort relationshipPort, RolePermissionPort rolePermissionPort, DelegationGuard delegationGuard) {
        this.relationshipPort = relationshipPort;
        this.rolePermissionPort = rolePermissionPort;
        this.delegationGuard = delegationGuard;
    }

    /**
     * The platform OWNER is out of reach of this API for everyone: no DENY, no revoking its relationships, no
     * suspending, no deleting. Ownership is set once by startup configuration (tsk.auth.bootstrap.owner.*). Without this
     * a lower role could lock the top role out, and the owner could not undo it (nobody may revoke their own role).
     */
    static final String OWNER_UNTOUCHABLE =
            "The platform OWNER cannot be denied, suspended, deleted or have roles revoked through this API";

    static final String NOT_ABOVE_TARGET = notAbove("delete");

    /**
     * True when {@code actor}'s global access is strictly greater than {@code target}'s: the actor can do everything the
     * target can (each of the target's global roles is one the actor could grant), and the actor has something the target
     * lacks (a global role the target could not itself grant). Equal access is not enough, and neither is access that is
     * only different. Roles that confer no permissions are ignored: they give nobody any standing.
     */
    boolean outranks(String actorId, String targetId) {
        if (actorId == null || targetId == null) return false;
        PrincipalRef actor = PrincipalRef.user(actorId);
        PrincipalRef target = PrincipalRef.user(targetId);
        for (String role : globalRoles(targetId)) {
            if (!delegationGuard.canDelegate(actor, role, ResourceRef.global())) return false;
        }
        for (String role : globalRoles(actorId)) {
            if (!delegationGuard.canDelegate(target, role, ResourceRef.global())) return true;
        }
        return false;
    }

    /** The refusal for an action on someone of equal or greater access, e.g. {@code notAbove("deny")}. */
    static String notAbove(String verb) {
        return "You cannot " + verb + " a user whose access is equal to or greater than your own";
    }

    /** Whether the user holds any global role that grants something (so there is a rank to protect). */
    boolean hasGlobalStanding(String userId) {
        return !globalRoles(userId).isEmpty();
    }

    /** The scope an audit entry names for a resource: nothing for the global scope, {@code type:id} otherwise. */
    static String scopeOf(ResourceRef resource) {
        return ResourceRef.global().equals(resource) ? null : resource.resourceType() + ":" + resource.resourceId();
    }

    /** The roles a user holds at the global scope through active ALLOW relationships, without the ones that grant nothing. */
    List<String> globalRoles(String userId) {
        List<String> roles = new ArrayList<>();
        for (Relationship r : relationshipPort.findBySubjectAndResource(PrincipalRef.user(userId), ResourceRef.global())) {
            if (r.isActive() && !r.isDeny() && !rolePermissionPort.permissionsForRole(r.role()).isEmpty()) roles.add(r.role());
        }
        return roles;
    }

    boolean isPlatformOwner(String userId) {
        return relationshipPort.findByResourceAndRole(ResourceRef.global(), OWNER_ROLE).stream()
                .anyMatch(r -> r.isActive() && !r.isDeny() && r.subject().principalId().equals(userId));
    }

    static boolean isSelf(String id, Authentication auth) {
        return auth != null && id.equals(auth.getName());
    }
}
