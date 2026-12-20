package dev.tsk.auth.core.authz.rebac;

import java.util.Optional;

/**
 * Lets the engine walk a resource up to its containing scope (e.g. {@code PROJECT -> WORKSPACE})
 * without knowing either type concretely, so a relationship granted on a parent resource implies
 * access to its children. Resource types with no parent (or types the consuming app never
 * registers a parent for) simply return {@link Optional#empty()}, which stops the walk.
 *
 * The default in-core implementation always returns empty (flat resources, no inheritance) —
 * consuming apps that want hierarchy override this bean.
 */
public interface ScopeHierarchyPort {

    /** The immediate parent resource of {@code resource}, if any. */
    Optional<ResourceRef> parentOf(ResourceRef resource);
}
