package dev.tsk.auth.provider.oauth2;

import dev.tsk.auth.core.authz.rbac.Permission;
import dev.tsk.auth.core.authz.rbac.RolePermissionPort;
import dev.tsk.auth.core.authz.rebac.PrincipalRef;
import dev.tsk.auth.core.authz.rebac.Relationship;
import dev.tsk.auth.core.authz.rebac.RelationshipPort;
import dev.tsk.auth.core.authz.rebac.ResourceRef;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * The role and permission claims of a social login's access token: the user's GLOBAL-scope relationships only
 * (resource-scoped decisions go through @Authorize/PolicyEngine at request time, not through token claims). Mirrors
 * dev.tsk.auth.autoconfigure.authz.AuthorizationResolver, which this module can't depend on.
 *
 * @param role        the first global role, or null
 * @param roles       every global role
 * @param permissions every permission those roles grant, in order, without repeats
 */
record GlobalRoleClaims(String role, List<String> roles, List<String> permissions) {

    static GlobalRoleClaims of(String userId, RelationshipPort relationshipPort, RolePermissionPort rolePermissionPort) {
        String role = null;
        List<String> roles = new ArrayList<>();
        Set<String> effectivePerms = new LinkedHashSet<>();
        if (relationshipPort != null && rolePermissionPort != null) {
            Set<Relationship> globalRelationships =
                    relationshipPort.findBySubjectAndResource(PrincipalRef.user(userId), ResourceRef.global());
            for (Relationship r : globalRelationships) {
                if (role == null) role = r.role();
                roles.add(r.role());
                for (Permission p : rolePermissionPort.permissionsForRole(r.role())) effectivePerms.add(p.toString());
            }
        }
        return new GlobalRoleClaims(role, roles, new ArrayList<>(effectivePerms));
    }
}
