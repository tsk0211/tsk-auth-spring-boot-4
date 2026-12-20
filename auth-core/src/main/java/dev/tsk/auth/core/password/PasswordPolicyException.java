package dev.tsk.auth.core.password;

import java.util.List;

/** A new password broke the {@link PasswordPolicy}; answered as 400 with the violations. */
public class PasswordPolicyException extends RuntimeException {

    private final transient List<PasswordViolation> violations;

    public PasswordPolicyException(List<PasswordViolation> violations) {
        super(violations.isEmpty() ? "Password is not acceptable" : violations.get(0).message());
        this.violations = List.copyOf(violations);
    }

    public List<PasswordViolation> getViolations() { return violations; }
}
