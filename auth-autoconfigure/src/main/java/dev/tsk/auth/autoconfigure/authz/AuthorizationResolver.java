package dev.tsk.auth.autoconfigure.authz;

import dev.tsk.auth.core.authz.rbac.Permission;
import dev.tsk.auth.core.authz.rbac.RolePermissionPort;
import dev.tsk.auth.core.authz.rebac.PrincipalRef;
import dev.tsk.auth.core.authz.rebac.Relationship;
import dev.tsk.auth.core.authz.rebac.RelationshipPort;
import dev.tsk.auth.core.authz.rebac.ResourceRef;
import dev.tsk.auth.core.model.BaseUser;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Computes the GLOBAL-scope role/permissions embedded in a user's JWT — the coarse, non-resource-
 * scoped authority needed for URL-matcher checks like {@code /v1/auth/admin/**} (see
 * {@link dev.tsk.auth.autoconfigure.AuthSecurityAutoConfiguration}).
 *
 * This is deliberately NOT the full authorization decision anymore: with ReBAC, most permissions
 * are scoped to a specific resource and can't be flattened into a token claim without knowing that
 * resource in advance. Resource-scoped checks go through {@code @Authorize} /
 * {@link dev.tsk.auth.core.authz.engine.PolicyEngine} at request time instead, querying
 * {@link RelationshipPort}/{@link RolePermissionPort} live. Only the handful of genuinely global
 * roles (platform admin, etc — relationships granted on {@link ResourceRef#global()}) are resolved
 * here, at token-mint time.
 */
public class AuthorizationResolver {

    private final RelationshipPort relationshipPort;
    private final RolePermissionPort rolePermissionPort;

    public AuthorizationResolver(RelationshipPort relationshipPort, RolePermissionPort rolePermissionPort) {
        this.relationshipPort = relationshipPort;
        this.rolePermissionPort = rolePermissionPort;
    }

    /**
     * The user's global-scope roles, ordered deterministically (oldest grant first).
     *
     * Only ALLOW-effect, ACTIVE relationships contribute. A {@link Relationship#EFFECT_DENY}
     * assignment is a revocation, not a grant — emitting its role here would put {@code ROLE_<name>}
     * in the token and hand the user the very authority the DENY was created to take away. Revoked
     * rows are skipped defensively too: the store layer already filters {@code status = 'ACTIVE'},
     * but a {@link RelationshipPort} implementation that forgets to must still fail closed rather
     * than revive a revoked grant — same defensive posture as
     * {@code RbacRoleGrantRule#grantFrom}.
     */
    public List<String> globalRoles(BaseUser user) {
        List<String> roles = new ArrayList<>();
        for (Relationship r : globalRelationships(user)) {
            if (r.isActive() && !r.isDeny()) roles.add(r.role());
        }
        return roles;
    }

    /** Roles whose permissions an ACTIVE, DENY-effect global relationship explicitly takes away. */
    private List<String> deniedGlobalRoles(BaseUser user) {
        List<String> roles = new ArrayList<>();
        for (Relationship r : globalRelationships(user)) {
            if (r.isActive() && r.isDeny()) roles.add(r.role());
        }
        return roles;
    }

    private Set<Relationship> globalRelationships(BaseUser user) {
        if (user.getId() == null) return Set.of();
        return relationshipPort.findBySubjectAndResource(PrincipalRef.user(user.getId()), ResourceRef.global());
    }

    /**
     * A single representative global role for display/back-compat purposes (e.g. the admin
     * console's "role" column) — the first global role found, or {@code null} if the user holds
     * none. A user may hold more than one; {@link #globalRoles(BaseUser)} returns all of them.
     */
    public String effectiveRole(BaseUser user) {
        List<String> roles = globalRoles(user);
        return roles.isEmpty() ? null : roles.get(0);
    }

    /**
     * Union of the permissions granted by every global ALLOW role the user holds, minus anything an
     * applicable global DENY role takes away, as "resource:action" strings.
     *
     * DENY subtraction is wildcard-aware and applied after the union, mirroring
     * {@code TskPolicyEngine}/{@code EvaluationState#isDenied}: an applicable DENY always beats
     * an applicable ALLOW regardless of which relationship was fetched first, so a global DENY on
     * {@code workspace:*} removes {@code workspace:read} even when an unrelated ALLOW role granted
     * it. Keeping the two paths consistent matters — these strings become authorities on the token,
     * and a claim the engine would deny must not be one the URL matchers accept.
     */
    public List<String> effectivePermissions(BaseUser user) {
        Set<Permission> denied = new LinkedHashSet<>();
        for (String role : deniedGlobalRoles(user)) {
            denied.addAll(rolePermissionPort.permissionsForRole(role));
        }

        Set<String> perms = new LinkedHashSet<>();
        for (String role : globalRoles(user)) {
            for (Permission p : rolePermissionPort.permissionsForRole(role)) {
                if (!isDenied(denied, p)) {
                    perms.add(p.toString());
                }
            }
        }
        return new ArrayList<>(perms);
    }

    private static boolean isDenied(Set<Permission> denied, Permission granted) {
        for (Permission d : denied) {
            if (d.matches(granted)) {
                return true;
            }
        }
        return false;
    }

    /** @deprecated kept for call-site compatibility; the {@code role} parameter is ignored — see {@link #effectivePermissions(BaseUser)}. */
    @Deprecated
    public List<String> effectivePermissions(BaseUser user, String role) {
        return effectivePermissions(user);
    }

    public RelationshipPort relationshipPort() {
        return relationshipPort;
    }

    public RolePermissionPort rolePermissionPort() {
        return rolePermissionPort;
    }
}
