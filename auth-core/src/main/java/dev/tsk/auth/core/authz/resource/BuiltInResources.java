package dev.tsk.auth.core.authz.resource;

import dev.tsk.auth.core.model.BaseUser;

import java.util.List;
import java.util.Set;

/**
 * The resource types tsk-auth itself owns.
 *
 * The library ships no *application* resource types — a consuming app declares those with
 * {@link AuthResource}. But {@code user} is different: the module owns the user model
 * ({@link BaseUser}, the {@code tsk_auth_users} table), the {@code identity:*} permission
 * vocabulary, and the admin API over users. If the library didn't register it, an app that never
 * subclasses {@link BaseUser} would have no user resource type at all, and nothing could be granted
 * or discovered per-user.
 *
 * <b>Why this is registered programmatically instead of annotating {@link BaseUser}.</b> Putting
 * {@code @AuthResource("user")} on {@link BaseUser} would do nothing: {@code AuthResourceScanner}
 * scans the consuming app's auto-configuration packages (or {@code tsk.auth.resources.base-packages}),
 * and {@code dev.tsk.auth.core.model} is under neither. The annotation would never be seen.
 *
 * <b>And it would not have caused a duplicate either way.</b> {@link AuthResource} is deliberately
 * not {@code @Inherited}, and Spring's {@code AnnotationTypeFilter} only traverses superclasses for
 * annotations that are — so {@code class User extends BaseUser} is not matched by the scan, and
 * {@code User.class.getAnnotation(AuthResource.class)} returns null regardless. One subclass, one
 * registration, and only if the subclass carries its own annotation.
 *
 * <b>Precedence.</b> An app that declares its own {@code @AuthResource("user")} (e.g. on its
 * {@code User extends BaseUser} entity) overrides this built-in — see
 * {@link TskResourceRegistry}. That is the point: their descriptor names the real entity class,
 * so {@link ResourceDescriptor#readId} reads the id off the actual instance.
 */
public final class BuiltInResources {

    /**
     * The resource type for a user account.
     *
     * Note this is {@code "user"}, while the built-in permissions live in the {@code identity:}
     * namespace ({@code identity:user-read}, {@code identity:role-assign}, …). That is intentional:
     * {@code identity} names the subsystem a permission belongs to, {@code user} names the kind of
     * thing a relationship is scoped to. To scope a check to one user account rather than globally,
     * name the type explicitly:
     *
     * <pre>{@code @Authorize(value = "identity:user-update", resourceType = "user", resourceParam = "id")}</pre>
     *
     * Without {@code resourceType}, {@code @Authorize} derives it from the permission's own
     * resource segment ({@code identity}), which is the global-ish subsystem scope, not one account.
     */
    public static final String USER_TYPE = "user";

    private BuiltInResources() {
    }

    /** The built-in {@code user} descriptor, bound to {@link BaseUser} with id field {@code id}. */
    public static ResourceDescriptor user() {
        return new ResourceDescriptor(
                USER_TYPE,
                BaseUser.class,
                "id",
                List.of("read", "create", "update", "disable", "delete", "role-assign"),
                null,
                // No ancestor scope to inherit from — a user account is a root resource. Listing
                // actions above switches ResourceDescriptor to explicit-allow-list inheritance, and
                // an empty set here is the correct expression of "nothing inherits into a user".
                Set.of(),
                List.of("status", "providers", "emailVerified", "phoneVerified", "mfaEnabled", "deleted"));
    }

    /** Every resource type the library registers on its own behalf. */
    public static List<ResourceDescriptor> all() {
        return List.of(user());
    }
}
