package dev.tsk.auth.core.authz.rbac;

import java.util.regex.Pattern;

/**
 * What a role name may be, wherever it is defined. The admin API is stricter (upper case, see its own rule); this is the
 * floor for every store: letters, digits, {@code _}, {@code -} and {@code .}, up to 100 characters. In particular no
 * {@code :} or {@code ,}, which the Redis caches use as separators, and no whitespace or control characters, which end up in
 * logs, tokens and headers (the gateway sends the roles as a comma-separated list).
 */
public final class RoleNames {

    private static final Pattern VALID = Pattern.compile("[A-Za-z0-9_.-]{1,100}");

    private RoleNames() {}

    public static boolean isValid(String role) {
        return role != null && VALID.matcher(role).matches();
    }

    /** @throws IllegalArgumentException when {@code role} is not a usable name */
    public static String requireValid(String role) {
        if (!isValid(role)) {
            throw new IllegalArgumentException("Invalid role name '" + role + "': use 1 to 100 letters, digits, '_', '-' or '.'");
        }
        return role;
    }
}
