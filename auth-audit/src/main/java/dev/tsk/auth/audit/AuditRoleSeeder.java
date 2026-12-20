package dev.tsk.auth.audit;

import dev.tsk.auth.core.authz.rbac.Permission;
import dev.tsk.auth.core.authz.rbac.RolePermissionPort;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.SmartInitializingSingleton;

/**
 * Gives the application the {@code AUDITOR} role the first time the audit module runs: it reads and exports the trail and
 * changes nothing. Done through {@link RolePermissionPort}, so it is the same for the JPA and the Mongo store, and an
 * application that leaves this module out never gets the role or the {@code system:audit-export} permission.
 *
 * <p>Only when the role does not exist yet: if an operator later edits or removes it, that stays.
 */
public class AuditRoleSeeder implements SmartInitializingSingleton {

    public static final String AUDITOR = "AUDITOR";
    static final Permission READ = new Permission("system", "audit");
    static final Permission EXPORT = new Permission("system", "audit-export");
    /** The gate to everything under {@code /admin/**}; read only. */
    static final Permission ADMIN_GATE = new Permission("identity", "user-read");

    private static final Logger log = LoggerFactory.getLogger(AuditRoleSeeder.class);

    private final ObjectProvider<RolePermissionPort> roles;

    public AuditRoleSeeder(ObjectProvider<RolePermissionPort> roles) {
        this.roles = roles;
    }

    @Override
    public void afterSingletonsInstantiated() {
        RolePermissionPort port = roles.getIfAvailable();
        if (port == null) return;
        try {
            if (port.allRoles().contains(AUDITOR)) return;
            port.assign(AUDITOR, READ);
            port.assign(AUDITOR, EXPORT);
            port.assign(AUDITOR, ADMIN_GATE);
            // exporting is a permission of its own: the OWNER holds it, the ADMIN does not
            port.assign("OWNER", EXPORT);
            log.info("[tsk-auth/audit] Created the AUDITOR role (system:audit, system:audit-export, identity:user-read).");
        } catch (RuntimeException e) {
            log.warn("[tsk-auth/audit] Could not create the AUDITOR role: {}", e.toString());
        }
    }
}
