package dev.tsk.auth.core.user;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Marks a field of the application's own user class as one that tsk-auth's endpoints never touch.
 *
 * <p>Every field you add to your user class ({@code class MyUser extends JpaBaseUser { String companyName; ... }}) is
 * part of the profile and can be set at sign-up and changed with {@code PATCH /accounts/{id}}. A {@code @Sensitive}
 * field is the exception, in both directions:
 * <ul>
 *   <li><b>never returned</b>: not in {@code GET /accounts/{id}}, not in the admin user views;</li>
 *   <li><b>never written</b>: a request that sends it (sign-up or PATCH) has that value ignored, exactly as if the
 *       field did not exist. The response does not say it was a real field.</li>
 * </ul>
 * Use it for anything the server alone decides or that must not leave it: an internal score, a billing id, a tenant
 * key, a flag that unlocks something. Your own code can of course still read and set it.
 *
 * <p>The same effect without touching the class: list the field's name in {@code tsk.auth.user.sensitive-fields}
 * (useful for a field you cannot annotate). To show a field but stop clients changing it, use
 * {@code tsk.auth.user.read-only-fields}.
 *
 * <p>May be placed on the field, or on its getter when JPA uses property access.
 */
@Documented
@Retention(RetentionPolicy.RUNTIME)
@Target({ElementType.FIELD, ElementType.METHOD})
public @interface Sensitive {
}
