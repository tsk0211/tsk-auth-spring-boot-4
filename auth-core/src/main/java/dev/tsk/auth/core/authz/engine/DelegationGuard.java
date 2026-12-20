package dev.tsk.auth.core.authz.engine;

import dev.tsk.auth.core.authz.rbac.Permission;
import dev.tsk.auth.core.authz.rbac.RolePermissionPort;
import dev.tsk.auth.core.authz.rebac.PrincipalRef;
import dev.tsk.auth.core.authz.rebac.ResourceRef;

import java.util.Set;

/**
 * Enforces the delegation boundary on {@code policy.assign}-style operations: holding a permission
 * that lets you call the grant API (e.g. {@code identity:role-assign}) must not by itself let you
 * grant a role you don't yourself effectively hold. "Can actor A assign role R to principal B at
 * scope S?" is answered by requiring A to already be authorized, via {@link PolicyEngine}, for
 * every permission R would confer at S — reusing the exact same rule pipeline (RBAC+ReBAC+ABAC,
 * scope-hierarchy walk, explicit-DENY precedence) that would decide A's own access, rather than a
 * separate/parallel privilege-comparison algorithm that could drift out of sync with it.
 *
 * An actor can therefore only delegate what they could do themselves — a narrower-scoped grant
 * cannot be used to escalate at a broader scope, and a role unknown to {@link RolePermissionPort}
 * (empty permission set) fails closed rather than being treated as "no permissions required."
 *
 * Known limitation (fails closed, not a security gap — just an occasional over-restriction): if
 * {@code roleToGrant} grants a wildcard permission (e.g. {@code project:*}), the actor must hold
 * that exact wildcard themselves to delegate it — holding every individual constituent permission
 * ({@code project:read}, {@code project:write}, ...) is not currently recognized as equivalent,
 * because the per-required-permission {@code authorize} check only asks whether the actor's own
 * grants cover that one exact {@link Permission}, not whether the actor's grants collectively
 * union up to the wildcard. An actor with narrower explicit permissions covering the same ground
 * as a wildcard role will therefore be denied delegation of that role even though they could
 * exercise every action it confers.
 */
public class DelegationGuard {

    private final PolicyEngine policyEngine;
    private final RolePermissionPort rolePermissionPort;

    public DelegationGuard(PolicyEngine policyEngine, RolePermissionPort rolePermissionPort) {
        this.policyEngine = policyEngine;
        this.rolePermissionPort = rolePermissionPort;
    }

    /**
     * Whether {@code actor} may grant {@code roleToGrant} to some other principal, scoped to
     * {@code scope}. Does not consider who the target principal is — only whether the actor
     * themselves could exercise everything the role would confer at that scope.
     */
    public boolean canDelegate(PrincipalRef actor, String roleToGrant, ResourceRef scope) {
        Set<Permission> required = rolePermissionPort.permissionsForRole(roleToGrant);
        if (required.isEmpty()) {
            // Unknown/empty-permission role: nothing to prove the actor holds equivalent access to
            // — fail closed rather than treating "no permissions" as trivially delegable.
            return false;
        }
        for (Permission permission : required) {
            AuthorizationContext ctx = AuthorizationContext.builder()
                    .principal(actor)
                    .permission(permission)
                    .resource(scope)
                    .build();
            if (!policyEngine.authorize(ctx).allowed()) {
                return false;
            }
        }
        return true;
    }
}
