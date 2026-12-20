package dev.tsk.auth.core.authz.rebac;

import java.util.Optional;

/**
 * Default {@link ScopeHierarchyPort}: every resource is flat, with no parent. Consuming apps
 * that want relationships on a parent resource to imply access to its children override this
 * with their own {@code @Bean} (e.g. walking a {@code PROJECT -> WORKSPACE} foreign key).
 */
public class NoOpScopeHierarchyPort implements ScopeHierarchyPort {

    @Override
    public Optional<ResourceRef> parentOf(ResourceRef resource) {
        return Optional.empty();
    }
}
