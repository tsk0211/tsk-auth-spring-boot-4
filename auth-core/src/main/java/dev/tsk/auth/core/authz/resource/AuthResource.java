package dev.tsk.auth.core.authz.resource;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Declares that the annotated class is a protected resource type the authorization engine can
 * grant access to. tsk-auth ships no default application resources — every resource type a
 * consuming app wants to authorize against must be declared with this annotation, e.g.:
 *
 * <pre>{@code
 * @AuthResource("project")
 * @Entity
 * public class Project {
 *     @Id
 *     private String id;
 * }
 * }</pre>
 *
 * Annotated types are discovered by classpath scanning at startup (see
 * {@code dev.tsk.auth.spring.resource.AuthResourceScanner}) and registered into a
 * {@link ResourceRegistry}. This annotation has no framework dependency (no JPA/Mongo/Spring
 * types), so it can be applied to any entity regardless of persistence technology.
 */
@Target(ElementType.TYPE)
@Retention(RetentionPolicy.RUNTIME)
public @interface AuthResource {

    /** The resource type string used everywhere else (permissions, relationships, policies). */
    String value();

    /** Name of the field holding the resource's own id, read reflectively. Defaults to "id". */
    String idField() default "id";

    /**
     * The {@code resource:action} actions this resource type supports, action-name only (e.g.
     * {@code {"read", "update", "delete"}}). Purely descriptive metadata for the Resource +
     * Action Registry (UI, validation) — the engine does not consult this to decide grants.
     * Empty (the default) means "not declared."
     */
    String[] actions() default {};

    /**
     * The resource type of this type's parent in the scope hierarchy (e.g. {@code "project"} for
     * an {@code "agent"} type), if any — descriptive only; the actual parent *instance* lookup at
     * evaluation time still goes through {@code ScopeHierarchyPort}, which this annotation does
     * not replace. Empty (the default) means "no declared parent type."
     */
    String parentType() default "";

    /**
     * Which of {@link #actions()} may be satisfied by a relationship granted on an ancestor
     * resource, rather than requiring a grant directly on this resource.
     * <p>
     * A type that declares no {@link #actions()} keeps the engine's original behavior: every
     * action inherits from an ancestor scope. Once a type declares {@code actions()}, this becomes
     * an explicit allow-list: only the named actions inherit ({@code "*"} means all of them), so
     * leaving it empty means <b>none</b> of the declared actions inherit. For example a
     * {@code "secret"} type with {@code actions = {"read","rotate"}} and no
     * {@code inheritableActions} never inherits from the parent project, while
     * {@code actions = {"read","execute"}, inheritableActions = {"read"}} inherits only {@code read}.
     */
    String[] inheritableActions() default {};

    /**
     * ABAC attribute names this resource type exposes to condition expressions (e.g.
     * {@code {"environment", "tenantId"}}) — descriptive metadata for the Resource + Action
     * Registry (validation, UI condition-builder); not consulted by {@code ConditionRegistry}
     * itself, which resolves attributes dynamically via {@code AttributeSource}.
     */
    String[] abacAttributes() default {};
}
