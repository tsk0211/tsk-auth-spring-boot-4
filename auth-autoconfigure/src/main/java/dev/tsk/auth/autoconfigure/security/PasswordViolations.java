package dev.tsk.auth.autoconfigure.security;

import dev.tsk.auth.autoconfigure.validation.StrongPasswordValidator;
import dev.tsk.auth.core.password.PasswordViolation;
import jakarta.validation.ConstraintViolation;
import org.hibernate.validator.engine.HibernateConstraintViolation;
import org.springframework.validation.FieldError;
import org.springframework.web.bind.MethodArgumentNotValidException;

import java.util.ArrayList;
import java.util.List;

/** Collects the password-rule violations that a {@link StrongPasswordValidator} attached to a failed request. */
final class PasswordViolations {

    private PasswordViolations() {}

    static List<PasswordViolation> of(MethodArgumentNotValidException ex) {
        List<PasswordViolation> out = new ArrayList<>();
        for (FieldError fe : ex.getBindingResult().getFieldErrors()) {
            if (!fe.contains(ConstraintViolation.class)) continue;
            ConstraintViolation<?> cv = fe.unwrap(ConstraintViolation.class);
            if (!(cv instanceof HibernateConstraintViolation<?> h)) continue;
            StrongPasswordValidator.Violations v = h.getDynamicPayload(StrongPasswordValidator.Violations.class);
            if (v != null) out.addAll(v.list());
        }
        return out;
    }
}
