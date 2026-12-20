package dev.tsk.auth.core.authz.resource;

import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * In-memory {@link ResourceRegistry}, populated at startup by the scanner.
 *
 * Two tiers, so precedence is explicit rather than a race:
 * <ul>
 *   <li><b>Built-ins</b> ({@link BuiltInResources}) are seeded at construction — the resource types
 *       the library owns, currently just {@code user}.</li>
 *   <li><b>Declared</b> types come from the app's {@code @AuthResource} scan and always win over a
 *       built-in of the same name. An app that annotates its own {@code User extends BaseUser}
 *       should get a descriptor pointing at its real entity class, not ours.</li>
 * </ul>
 *
 * Two <i>declared</i> classes claiming the same resource type is a different matter: that is an
 * application bug with no correct resolution, and it used to be a silent last-write-wins whose
 * outcome depended on classpath scan order. It now fails fast at startup.
 */
public class TskResourceRegistry implements ResourceRegistry {

    private final Map<String, ResourceDescriptor> builtIn = new LinkedHashMap<>();
    private final Map<String, ResourceDescriptor> declared = new ConcurrentHashMap<>();

    public TskResourceRegistry() {
        this(BuiltInResources.all());
    }

    /** Test/advanced seam: construct with an explicit built-in set (pass an empty list for none). */
    public TskResourceRegistry(Collection<ResourceDescriptor> builtInDescriptors) {
        for (ResourceDescriptor descriptor : builtInDescriptors) {
            builtIn.put(descriptor.resourceType(), descriptor);
        }
    }

    @Override
    public Optional<ResourceDescriptor> byType(String resourceType) {
        ResourceDescriptor declaredMatch = declared.get(resourceType);
        return declaredMatch != null
                ? Optional.of(declaredMatch)
                : Optional.ofNullable(builtIn.get(resourceType));
    }

    @Override
    public void register(ResourceDescriptor descriptor) {
        ResourceDescriptor existing = declared.putIfAbsent(descriptor.resourceType(), descriptor);
        if (existing != null && !existing.entityClass().equals(descriptor.entityClass())) {
            throw new IllegalStateException(
                    "Duplicate @AuthResource type '" + descriptor.resourceType() + "' declared by both "
                            + existing.entityClass().getName() + " and " + descriptor.entityClass().getName()
                            + ". A resource type must map to exactly one class — rename one of them.");
        }
    }

    /** Declared types first, then any built-in that no declared type has overridden. */
    @Override
    public Collection<ResourceDescriptor> all() {
        Map<String, ResourceDescriptor> merged = new LinkedHashMap<>(builtIn);
        merged.putAll(declared);
        return merged.values();
    }
}
