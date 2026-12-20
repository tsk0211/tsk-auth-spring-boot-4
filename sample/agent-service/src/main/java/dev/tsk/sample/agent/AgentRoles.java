package dev.tsk.sample.agent;

import dev.tsk.auth.core.authz.rbac.Permission;
import dev.tsk.auth.core.authz.rbac.RolePermissionPort;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Component;

/**
 * Seeds this service's roles and permissions at startup.
 *
 * <p>{@link RolePermissionPort#assign} creates the role and the permission when they do not exist yet, and does
 * nothing when they do, so it is safe to run on every start. A role created through the admin API can only use
 * permissions that already exist, which is why the application seeds its own permissions here first.
 *
 * <pre>
 *   AGENT_OWNER   agent:read  agent:update  agent:delete  agent:share     given to the creator of an agent
 *   AGENT_EDITOR  agent:read  agent:update                                 given when the owner shares "as editor"
 *   AGENT_VIEWER  agent:read                                               given when the owner shares "as viewer"
 *   USER          agent:create                                             every signed-up account may create agents
 *   ADMIN, OWNER  agent:* (all of the above)                               platform administrators see every agent
 * </pre>
 *
 * Because {@code USER} is a <i>global</i> role that every account holds, {@code agent:create} is a global permission.
 * Taking it away from one person is a single explicit-deny relationship on the global scope (see the admin console).
 */
@Component
public class AgentRoles implements ApplicationRunner {

    public static final String OWNER = "AGENT_OWNER";
    public static final String EDITOR = "AGENT_EDITOR";
    public static final String VIEWER = "AGENT_VIEWER";

    private static final Logger log = LoggerFactory.getLogger(AgentRoles.class);

    private final RolePermissionPort roles;

    public AgentRoles(RolePermissionPort roles) {
        this.roles = roles;
    }

    @Override
    public void run(ApplicationArguments args) {
        grant(OWNER, "read", "update", "delete", "share");
        grant(EDITOR, "read", "update");
        grant(VIEWER, "read");

        grant("USER", "create");
        for (String platformRole : new String[] {"ADMIN", "OWNER"}) {
            grant(platformRole, "create", "read", "update", "delete", "share");
        }
        log.info("[sample] agent roles and permissions seeded");
    }

    private void grant(String role, String... actions) {
        for (String action : actions) {
            roles.assign(role, new Permission("agent", action));
        }
    }
}
