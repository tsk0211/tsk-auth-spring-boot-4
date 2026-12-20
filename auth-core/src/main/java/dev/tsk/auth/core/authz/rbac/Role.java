package dev.tsk.auth.core.authz.rbac;

/**
 * A flat, independent permission bundle identified by name.
 *
 * Deliberately has no rank or hierarchy: two roles never need to be compared to each other,
 * they only ever grant permissions. A consuming app adds a new role by giving it a name and
 * a permission set — nothing else in the system needs to know where it "sits" relative to
 * other roles.
 */
public record Role(String name) {

    public Role {
        if (name == null || name.isBlank()) {
            throw new IllegalArgumentException("role name must not be blank");
        }
    }
}
