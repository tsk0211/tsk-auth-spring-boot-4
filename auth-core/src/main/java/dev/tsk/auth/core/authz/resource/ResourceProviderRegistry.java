package dev.tsk.auth.core.authz.resource;

import java.util.Optional;

/** Holds one {@link ResourceProvider} per resource type known to the running application. */
public interface ResourceProviderRegistry {

    Optional<ResourceProvider> byType(String resourceType);
}
