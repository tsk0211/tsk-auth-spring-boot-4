package dev.tsk.auth.subscription.entitle;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * On a controller method or class: the signed-in user's plan must include the feature. In enforce mode a user without
 * it gets {@code 403 {"error":"feature_not_in_plan","feature":"..."}}; warn mode logs it; off mode lets everyone through.
 * <pre>{@code
 * @RequiresFeature("export")
 * @GetMapping("/reports/export")
 * public byte[] export() { ... }
 * }</pre>
 */
@Target({ElementType.METHOD, ElementType.TYPE})
@Retention(RetentionPolicy.RUNTIME)
public @interface RequiresFeature {

    /** The feature name, as listed in the plan's {@code features}. */
    String value();
}
