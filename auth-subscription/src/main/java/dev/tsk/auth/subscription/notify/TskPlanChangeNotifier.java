package dev.tsk.auth.subscription.notify;

import dev.tsk.auth.core.authz.rbac.Permission;
import dev.tsk.auth.core.authz.rbac.RolePermissionPort;
import dev.tsk.auth.core.authz.rebac.PrincipalRef;
import dev.tsk.auth.core.authz.rebac.Relationship;
import dev.tsk.auth.core.authz.rebac.RelationshipPort;
import dev.tsk.auth.core.authz.rebac.ResourceRef;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

/**
 * Default {@link PlanChangeNotifier}: every user who holds, system-wide, a role that grants the plan-write permission
 * (OWNER and ADMIN by default, and any custom role given it) gets one {@code SUBSCRIPTION_PLAN_CHANGED} event, which the
 * notifications module shows and the mailer emails.
 */
public class TskPlanChangeNotifier implements PlanChangeNotifier {

    private static final Logger log = LoggerFactory.getLogger(TskPlanChangeNotifier.class);

    private final RolePermissionPort roles;
    private final RelationshipPort relationships;
    private final AuthEventPublisher publisher;
    private final Permission permission;

    public TskPlanChangeNotifier(RolePermissionPort roles, RelationshipPort relationships, AuthEventPublisher publisher,
                                 Permission permission) {
        this.roles = roles;
        this.relationships = relationships;
        this.publisher = publisher;
        this.permission = permission;
    }

    @Override
    public void planChanged(String planCode, String change, String actor) {
        try {
            Map<String, String> meta = new LinkedHashMap<>();
            meta.put("plan", planCode);
            if (change != null) meta.put("change", change);
            if (actor != null) meta.put("actor", actor);
            for (String admin : recipients()) {
                publisher.publish(AuthEvent.of(EventType.SUBSCRIPTION_PLAN_CHANGED, admin, TskSubscriptionNotifier.PROVIDER, null, null,
                        true, Map.copyOf(meta)));
            }
        } catch (RuntimeException e) {
            log.warn("[tsk-auth/subscription] Could not tell the admins about the change to plan {}: {}", planCode, e.toString());
        }
    }

    /** The ids of the users who hold a plan-writing role system-wide. */
    Set<String> recipients() {
        Set<String> users = new LinkedHashSet<>();
        for (String role : roles.allRoles()) {
            if (roles.permissionsForRole(role).stream().noneMatch(p -> p.matches(permission))) continue;
            for (Relationship r : relationships.findByResourceAndRole(ResourceRef.global(), role)) {
                if (r.isActive() && !r.isDeny() && PrincipalRef.USER_TYPE.equals(r.subject().principalType())) {
                    users.add(r.subject().principalId());
                }
            }
        }
        return users;
    }
}
