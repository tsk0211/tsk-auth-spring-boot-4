package dev.tsk.auth.autoconfigure.validation;

import jakarta.validation.Constraint;
import jakarta.validation.Payload;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * A new password that meets the {@link dev.tsk.auth.core.password.PasswordPolicy} (in a Spring application, the
 * policy bean; elsewhere the built-in defaults). When it fails, the violations travel with the error as a
 * Hibernate Validator dynamic payload, so the 400 response can list their codes.
 *
 * Length is measured in UTF-8 bytes at the top end (72 by default) because BCrypt only uses the first 72 bytes and
 * refuses longer input.
 *
 * {@code null} is valid here; combine with {@code @NotBlank} when the field is required.
 */
@Documented
@Constraint(validatedBy = StrongPasswordValidator.class)
@Target({ElementType.FIELD, ElementType.METHOD, ElementType.PARAMETER, ElementType.RECORD_COMPONENT, ElementType.ANNOTATION_TYPE})
@Retention(RetentionPolicy.RUNTIME)
public @interface StrongPassword {

    String message() default "password does not meet the password rules";

    Class<?>[] groups() default {};

    Class<? extends Payload>[] payload() default {};
}
