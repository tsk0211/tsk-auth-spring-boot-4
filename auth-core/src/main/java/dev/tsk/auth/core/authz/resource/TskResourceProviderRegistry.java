package dev.tsk.auth.core.authz.resource;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;
import java.util.stream.Collectors;

/** Simple in-memory {@link ResourceProviderRegistry}, indexed once from all known providers. */
public class TskResourceProviderRegistry implements ResourceProviderRegistry {

    private final Map<String, ResourceProvider> byType;

    public TskResourceProviderRegistry(List<ResourceProvider> providers) {
        this.byType = providers.stream()
                .collect(Collectors.toMap(ResourceProvider::resourceType, Function.identity(),
                        (a, b) -> a));
    }

    @Override
    public Optional<ResourceProvider> byType(String resourceType) {
        return Optional.ofNullable(byType.get(resourceType));
    }
}
