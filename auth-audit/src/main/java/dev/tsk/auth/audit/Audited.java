package dev.tsk.auth.audit;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Says whether, and how, a controller method is recorded in the audit trail. It is separate from
 * {@link dev.tsk.auth.spring.authorize.Authorize}: who may call an endpoint and whether the call is recorded are different
 * questions (a sign-in is open to everyone and must be recorded; a "list my notifications" call is secured and should not be).
 *
 * <p><b>Without this annotation</b> an endpoint that carries {@code @Authorize} and changes something (POST, PUT, PATCH,
 * DELETE) is recorded automatically as {@code "<METHOD> <path>"}, so a new endpoint cannot be forgotten. Reads are not.
 * Change that with {@code tsk.auth.audit.endpoints} ({@code secured-mutating}, {@code annotated} or {@code none}).
 *
 * <pre>{@code
 * @Authorize("workspace:rename")
 * @Audited(action = "workspace.rename", subjectType = "workspace", subject = "id", scope = "id")
 * @PutMapping("/workspaces/{id}")          // recorded: who, when, outcome, workspace id
 *
 * @Authorize("report:read") @Audited       // a read that is worth recording
 * @GetMapping("/reports/{id}")
 *
 * @Authorize("notification:read") @Audited(enabled = false)    // secured, changes something, and not worth recording
 * @PostMapping("/notifications/read-all")
 * }</pre>
 *
 * It records <i>that</i> the call happened and how it ended. What changed from what to what is only known to your code: add
 * that with {@code AuditTrail} ({@code audit.record("workspace.rename").change("name", old, new).commit()}); when a method
 * records an entry that way, the automatic one for the same request is left out.
 */
@Target({ElementType.METHOD, ElementType.TYPE})
@Retention(RetentionPolicy.RUNTIME)
@Documented
public @interface Audited {

    /** A stable dotted name for the action, such as {@code workspace.rename}. Default: the HTTP method and path. */
    String action() default "";

    /** What kind of thing the call acts on ({@code workspace}, {@code project} ...). */
    String subjectType() default "";

    /** The name of the path variable (or, failing that, the request parameter) that holds the id of that thing. */
    String subject() default "";

    /** The name of the path variable or request parameter that holds the workspace or project the call happens in. */
    String scope() default "";

    /** {@code false} keeps this endpoint out of the trail even though it is secured and changes something. */
    boolean enabled() default true;
}
