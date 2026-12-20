package dev.tsk.email.template;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Describes one message kind to whoever edits it: which {@code {{fields}}} a template may use, which
 * must have a value, and which must stay in the text so the message still works (for example the
 * verification link). This is what the schema endpoint of an application returns, and what
 * {@link TemplateValidator} checks a draft against.
 *
 * Only declared paths can be rendered, so passing a whole entity into the context does not expose its
 * other fields (a password hash, say) to a template.
 */
public record TemplateSchema(String key, String description, List<Field> fields, List<List<String>> requiredAnyOf) {

    public enum Type { TEXT, URL }

    /**
     * @param required if true, rendering fails when the value is missing or blank
     * @param type     URL values must be http(s) links or rendering fails
     */
    public record Field(String path, String description, Type type, boolean required) {}

    public TemplateSchema {
        if (!EmailTemplate.isValidKey(key)) throw new IllegalArgumentException("schema key is not allowed");
        fields = List.copyOf(fields);
        Set<String> paths = fields.stream().map(Field::path).collect(Collectors.toSet());
        requiredAnyOf = requiredAnyOf.stream().map(List::copyOf).toList();
        for (List<String> group : requiredAnyOf) {
            for (String p : group) {
                if (!paths.contains(p)) throw new IllegalArgumentException("requiredAnyOf references an undeclared field: " + p);
            }
        }
    }

    public Optional<Field> field(String path) {
        return fields.stream().filter(f -> f.path().equals(path)).findFirst();
    }

    public boolean allows(String path) {
        return field(path).isPresent();
    }

    public static Builder builder(String key, String description) {
        return new Builder(key, description);
    }

    public static final class Builder {
        private final String key;
        private final String description;
        private final List<Field> fields = new ArrayList<>();
        private final List<List<String>> anyOf = new ArrayList<>();

        private Builder(String key, String description) {
            this.key = key;
            this.description = description;
        }

        public Builder text(String path, String description) { fields.add(new Field(path, description, Type.TEXT, false)); return this; }
        public Builder requiredText(String path, String description) { fields.add(new Field(path, description, Type.TEXT, true)); return this; }
        public Builder url(String path, String description) { fields.add(new Field(path, description, Type.URL, false)); return this; }
        public Builder requiredUrl(String path, String description) { fields.add(new Field(path, description, Type.URL, true)); return this; }

        /** The template body must reference at least one of these paths as {@code {{path}}}. */
        public Builder requireAnyOf(String... paths) { anyOf.add(List.of(paths)); return this; }

        public TemplateSchema build() {
            return new TemplateSchema(key, description, fields, anyOf);
        }
    }
}
