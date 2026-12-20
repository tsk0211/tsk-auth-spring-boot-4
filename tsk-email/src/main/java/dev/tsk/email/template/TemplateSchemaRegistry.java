package dev.tsk.email.template;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/** All known message schemas, by template key. */
public class TemplateSchemaRegistry {

    private final Map<String, TemplateSchema> schemas = new ConcurrentHashMap<>();

    public TemplateSchemaRegistry() {}

    public TemplateSchemaRegistry(List<TemplateSchemaProvider> providers) {
        providers.forEach(p -> p.schemas().forEach(this::register));
    }

    public void register(TemplateSchema schema) {
        schemas.put(schema.key(), schema);
    }

    public Optional<TemplateSchema> find(String key) {
        return Optional.ofNullable(schemas.get(key));
    }

    public List<TemplateSchema> all() {
        return schemas.values().stream().sorted(java.util.Comparator.comparing(TemplateSchema::key)).toList();
    }
}
