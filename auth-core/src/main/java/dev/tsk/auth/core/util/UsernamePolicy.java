package dev.tsk.auth.core.util;

import java.util.regex.Pattern;

/**
 * Format rule for usernames, shared by registration, profile update, and the
 * username-availability check so all three enforce the exact same constraint.
 *
 * Allowed: letters, digits, underscore, dot. Length 3-30.
 */
public final class UsernamePolicy {

    public static final int MIN_LENGTH = 3;
    public static final int MAX_LENGTH = 30;
    public static final String REGEX = "^[a-zA-Z0-9_.]{" + MIN_LENGTH + "," + MAX_LENGTH + "}$";

    private static final Pattern PATTERN = Pattern.compile(REGEX);

    private UsernamePolicy() {}

    public static boolean isValid(String username) {
        return username != null && PATTERN.matcher(username).matches();
    }
}
