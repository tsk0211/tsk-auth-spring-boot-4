package dev.tsk.auth.spring.authorize;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Method-security annotation backed by the {@link dev.tsk.auth.core.authz.engine.PolicyEngine}.
 * Placed on a controller/service method, it resolves an {@link dev.tsk.auth.core.authz.engine.AuthorizationContext}
 * from the current {@code SecurityContextHolder} authentication plus (optionally) one method
 * argument identifying the target resource, and denies the call before its body runs if the
 * engine says DENY.
 *
 * <pre>{@code
 * @Authorize(value = "project:read", resourceParam = "projectId")
 * @GetMapping("/projects/{projectId}")
 * public Project getProject(@PathVariable String projectId) { ... }
 * }</pre>
 *
 * Resource resolution reads the id from the already-bound method argument (Spring MVC's own
 * {@code @PathVariable}/{@code @RequestParam} binding), never by re-parsing raw request data
 * inside the aspect — this keeps the resource id tied to whatever validation already happened on
 * the way in, closing the confused-deputy risk of an aspect trusting a second, independently
 * parsed copy of the same value.
 */
@Target(ElementType.METHOD)
@Retention(RetentionPolicy.RUNTIME)
public @interface Authorize {

    /** The permission being checked, in {@code "resource:action"} form. */
    String value();

    /**
     * Name of the method parameter supplying the resource id. Empty (the default) means this is a
     * global-scope permission check with no specific resource.
     */
    String resourceParam() default "";

    /**
     * The {@code @AuthResource} type string to check against. Defaults to the resource half of
     * {@link #value()} (the text before the ':') when left blank, which covers the common case
     * where the permission's resource segment already names the resource type.
     */
    String resourceType() default "";
}
