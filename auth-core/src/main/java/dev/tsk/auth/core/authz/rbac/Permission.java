package dev.tsk.auth.core.authz.rbac;

/**
 * A single grantable action on a resource type, in {@code resource:action} form
 * (e.g. {@code "project:read"}, {@code "identity:user-delete"}).
 *
 * A permission whose {@link #action()} is {@code "*"} is a wildcard matching every
 * action on that resource type (e.g. {@code "workspace:*"}).
 */
public record Permission(String resource, String action) {

    public Permission {
        if (resource == null || resource.isBlank()) {
            throw new IllegalArgumentException("resource must not be blank");
        }
        if (action == null || action.isBlank()) {
            throw new IllegalArgumentException("action must not be blank");
        }
    }

    /** Parses a {@code "resource:action"} string. Throws if the format is invalid. */
    public static Permission parse(String value) {
        if (value == null) {
            throw new IllegalArgumentException("permission string must not be null");
        }
        int idx = value.indexOf(':');
        if (idx <= 0 || idx == value.length() - 1) {
            throw new IllegalArgumentException("permission must be in 'resource:action' form: " + value);
        }
        return new Permission(value.substring(0, idx), value.substring(idx + 1));
    }

    /** Whether this permission (possibly a wildcard) covers the given requested permission. */
    public boolean matches(Permission requested) {
        if (!resource.equals(requested.resource)) {
            return false;
        }
        return action.equals("*") || action.equals(requested.action);
    }

    @Override
    public String toString() {
        return resource + ":" + action;
    }
}
