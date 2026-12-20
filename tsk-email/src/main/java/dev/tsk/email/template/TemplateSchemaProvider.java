package dev.tsk.email.template;

import java.util.List;

/** Expose a bean of this type to register message schemas; the {@link TemplateSchemaRegistry} collects them. */
@FunctionalInterface
public interface TemplateSchemaProvider {
    List<TemplateSchema> schemas();
}
