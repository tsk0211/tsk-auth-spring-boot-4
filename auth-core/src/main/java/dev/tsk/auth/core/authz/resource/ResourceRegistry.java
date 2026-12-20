package dev.tsk.auth.core.authz.resource;

import java.util.Collection;
import java.util.Optional;

/**
 * Holds one {@link ResourceDescriptor} per {@link AuthResource}-annotated type known to the
 * running application, populated at startup before any authorization check can run.
 */
public interface ResourceRegistry {

    Optional<ResourceDescriptor> byType(String resourceType);

    void register(ResourceDescriptor descriptor);

    Collection<ResourceDescriptor> all();
}
