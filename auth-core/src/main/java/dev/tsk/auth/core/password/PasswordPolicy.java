package dev.tsk.auth.core.password;

import java.util.Collection;
import java.util.List;

/**
 * Decides whether a new password is acceptable. Applied on sign-up, password change and password reset.
 * An application replaces the built-in policy by defining its own bean of this type.
 */
public interface PasswordPolicy {

    /**
     * Every rule the password breaks; empty when it is acceptable.
     *
     * @param identity values the password must not contain, such as the email's local part or the username;
     *                 null or blank entries are ignored
     */
    List<PasswordViolation> check(String password, Collection<String> identity);

    default List<PasswordViolation> check(String password) {
        return check(password, List.of());
    }

    /** Throws {@link PasswordPolicyException} when the password breaks any rule. */
    default void enforce(String password, Collection<String> identity) {
        List<PasswordViolation> violations = check(password, identity);
        if (!violations.isEmpty()) throw new PasswordPolicyException(violations);
    }
}
