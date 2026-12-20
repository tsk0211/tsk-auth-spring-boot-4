package dev.tsk.auth.autoconfigure.validation;

import dev.tsk.auth.autoconfigure.crypto.password.TskPasswordPolicy;
import dev.tsk.auth.core.password.PasswordPolicy;
import dev.tsk.auth.core.password.PasswordViolation;
import jakarta.validation.ConstraintValidator;
import jakarta.validation.ConstraintValidatorContext;
import org.hibernate.validator.constraintvalidation.HibernateConstraintValidatorContext;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;

import java.util.List;

/** Checks a {@link StrongPassword} field against the {@link PasswordPolicy}. */
public class StrongPasswordValidator implements ConstraintValidator<StrongPassword, String> {

    private final PasswordPolicy policy;

    /** Outside Spring (a plain Bean Validation factory): the built-in defaults. */
    public StrongPasswordValidator() {
        this.policy = TskPasswordPolicy.defaults();
    }

    @Autowired
    public StrongPasswordValidator(ObjectProvider<PasswordPolicy> policy) {
        this.policy = policy.getIfAvailable(TskPasswordPolicy::defaults);
    }

    @Override
    public boolean isValid(String value, ConstraintValidatorContext context) {
        if (value == null) return true;
        List<PasswordViolation> violations = policy.check(value);
        if (violations.isEmpty()) return true;
        context.disableDefaultConstraintViolation();
        if (context instanceof HibernateConstraintValidatorContext h) h.withDynamicPayload(new Violations(violations));
        context.buildConstraintViolationWithTemplate(escape(violations.get(0).message())).addConstraintViolation();
        return false;
    }

    /** Message templates treat braces and dollar signs as expressions; a violation message is plain text. */
    private static String escape(String text) {
        return text.replace("\\", "\\\\").replace("{", "\\{").replace("}", "\\}").replace("$", "\\$");
    }

    /** The dynamic payload carried by a failed check. */
    public record Violations(List<PasswordViolation> list) {}
}
