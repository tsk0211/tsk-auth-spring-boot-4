package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.core.audit.AuditChange;
import dev.tsk.auth.core.audit.AuditDetail;
import dev.tsk.auth.core.authz.engine.AuthorizationContext;
import dev.tsk.auth.core.authz.engine.PolicyEngine;
import dev.tsk.auth.core.authz.rbac.Permission;
import dev.tsk.auth.core.authz.rbac.RolePermissionPort;
import dev.tsk.auth.core.authz.rebac.PrincipalRef;
import dev.tsk.auth.core.authz.rebac.ResourceRef;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * {@code POST /admin/roles}: defines a new role and its permission bundle for {@link TskAdminUserController}.
 *
 * {@code POST /roles} shares that same {@code identity:role-assign} gate rather than a separate
 * permission: defining a role by itself confers nothing (it's an empty DB row until someone is
 * granted it), and granting it is already delegation-guarded below — so splitting "define" and
 * "assign" into two permissions wouldn't add a real boundary, only two seed migrations to keep in
 * sync. Defining a role that bundles a permission the caller doesn't themselves hold is still
 * rejected proactively (not just left to fail later at grant time), so no orphaned/unusable role
 * definitions accumulate and a caller can't probe which permissions exist by seeing which get
 * accepted into a role they can never actually hand out.
 */
final class AdminRoleCreator {

    /** 2-64 chars, upper-case letters/digits/underscore, must start with a letter. */
    private static final Pattern ROLE_NAME_PATTERN = Pattern.compile("[A-Z][A-Z0-9_]{1,63}");

    private final RolePermissionPort rolePermissionPort;
    private final PolicyEngine policyEngine;
    private final AuthEventPublisher events;
    private final AdminResponses responses;

    AdminRoleCreator(RolePermissionPort rolePermissionPort, PolicyEngine policyEngine, AuthEventPublisher events,
                     AdminResponses responses) {
        this.rolePermissionPort = rolePermissionPort;
        this.policyEngine = policyEngine;
        this.events = events;
        this.responses = responses;
    }

    ResponseEntity<?> create(AdminUserApi.CreateRoleRequest req, Authentication auth) {
        String role = req.getName() == null ? "" : req.getName().trim().toUpperCase(Locale.ROOT);
        if (!ROLE_NAME_PATTERN.matcher(role).matches()) {
            return AdminResponses.badRequest("role name must be 2-64 chars: upper-case letters, digits, underscore, starting with a letter");
        }
        if (AdminRankRules.OWNER_ROLE.equals(role)) {
            return responses.deny("createRole", null, auth, "OWNER cannot be created through this API");
        }
        if (rolePermissionPort.allRoles().contains(role)) {
            // Reject rather than treat as idempotent: silently allowing this would let this
            // endpoint double as an unguarded "add a permission to an already-widely-held role"
            // API, bypassing the delegation check that every individual grant goes through.
            return AdminResponses.badRequest("Role already exists: " + role);
        }

        List<String> requested = req.getPermissions() == null ? List.of() : req.getPermissions();
        Set<Permission> known = rolePermissionPort.allPermissions();
        List<Permission> toAssign = new ArrayList<>();
        for (String raw : requested) {
            Permission permission;
            try {
                permission = Permission.parse(raw);
            } catch (IllegalArgumentException e) {
                return AdminResponses.badRequest("Invalid permission: " + raw);
            }
            if (!known.contains(permission)) {
                return AdminResponses.badRequest("Unknown permission: " + raw);
            }
            toAssign.add(permission);
        }

        String actor = auth != null ? auth.getName() : null;
        if (actor == null) {
            return responses.deny("createRole", null, auth, "No authenticated principal");
        }
        // A role is inert until granted, and grantRelationship() below already refuses to hand out
        // anything the granting actor doesn't themselves hold — so this can't itself be used to
        // escalate. It's checked here anyway, proactively, so a caller doesn't accumulate role
        // definitions nobody who can define them could ever actually grant.
        for (Permission permission : toAssign) {
            AuthorizationContext ctx = AuthorizationContext.builder()
                    .principal(PrincipalRef.user(actor))
                    .permission(permission)
                    .resource(ResourceRef.global())
                    .build();
            if (!policyEngine.authorize(ctx).allowed()) {
                return responses.deny("createRole", null, auth, "You cannot bundle permission '" + permission + "' into a new role — you don't hold it yourself");
            }
        }

        rolePermissionPort.defineRole(role);
        for (Permission permission : toAssign) {
            rolePermissionPort.assign(role, permission);
        }

        events.publish(AuthEvent.of(EventType.ROLE_DEFINED, actor, "ADMIN", null, null, true,
                Map.of("role", role, "permissions", String.join(",", requested), "by", actor))
                .withDetail(new AuditDetail(actor, null, null, "role", role, null,
                        List.of(new AuditChange("permissions", null, String.join(",", requested))))));

        Map<String, Object> dto = new LinkedHashMap<>();
        dto.put("role", role);
        dto.put("permissions", requested);
        return ResponseEntity.ok(dto);
    }
}
