package dev.tsk.auth.subscription.plan;

import dev.tsk.auth.core.authz.rbac.Permission;
import dev.tsk.auth.core.authz.rbac.RolePermissionPort;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.SmartInitializingSingleton;

import java.util.List;

/**
 * At start, gives the plan-write permission to the configured roles ({@code tsk.auth.subscription.admin.grant-to}, OWNER
 * and ADMIN by default) that do not hold it yet. Any other role can be given it through the role admin API; whoever holds
 * it may manage plans and is told about plan changes.
 */
public class TskPlanPermissions implements SmartInitializingSingleton {

    /** The permission the plan admin endpoints check. */
    public static final String PLAN_WRITE = "plan:write";

    private static final Logger log = LoggerFactory.getLogger(TskPlanPermissions.class);

    private final RolePermissionPort roles;
    private final List<String> grantTo;

    public TskPlanPermissions(RolePermissionPort roles, List<String> grantTo) {
        this.roles = roles;
        this.grantTo = grantTo == null ? List.of() : grantTo.stream().filter(java.util.Objects::nonNull).toList();
    }

    @Override
    public void afterSingletonsInstantiated() {
        Permission write = Permission.parse(PLAN_WRITE);
        for (String role : grantTo) {
            try {
                if (role.isBlank() || roles.permissionsForRole(role).contains(write)) continue;
                roles.assign(role, write);
                log.info("[tsk-auth/subscription] Gave {} the {} permission", role, PLAN_WRITE);
            } catch (RuntimeException e) {
                log.warn("[tsk-auth/subscription] Could not give {} the {} permission: {}", role, PLAN_WRITE, e.toString());
            }
        }
    }
}
