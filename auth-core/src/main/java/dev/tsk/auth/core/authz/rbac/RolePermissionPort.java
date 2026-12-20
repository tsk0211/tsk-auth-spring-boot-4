package dev.tsk.auth.core.authz.rbac;

import java.util.Set;

/**
 * Port for the role &rarr; permission bundle data: what a role, on its own, is allowed to do.
 *
 * This port knows nothing about *who* holds a role or *where* it applies — that's
 * {@link dev.tsk.auth.core.authz.rebac.RelationshipPort}. It only answers "if a subject holds
 * this role, what permissions does that grant?" A missing/unknown role must return an empty set
 * (never throw, never fall back to a default) so the engine's fail-closed behavior holds.
 */
public interface RolePermissionPort {

    /** Every role the system currently knows about — built-in plus app-defined. */
    Set<String> allRoles();

    /** Every permission the system currently knows about. */
    Set<Permission> allPermissions();

    /** The permissions a single role grants. Unknown roles grant nothing (empty set, never null). */
    Set<Permission> permissionsForRole(String role);

    /** Defines a role (idempotent — creating an already-known role is a no-op). */
    void defineRole(String role);

    /** Grants a permission to a role. The role must already be defined. */
    void assign(String role, Permission permission);

    /** Revokes a permission from a role. No-op if not currently granted. */
    void revoke(String role, Permission permission);
}
