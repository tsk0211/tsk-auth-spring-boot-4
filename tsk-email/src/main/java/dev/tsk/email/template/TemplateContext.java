package dev.tsk.email.template;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;

import java.time.temporal.TemporalAccessor;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Builds the data a template reads. Anything you put in (a User, a record, a map) becomes a tree of
 * key/value pairs, so {@code context.put("user", user)} makes {@code {{user.name}}} work. Objects are
 * converted the way Jackson would write them as JSON: getters and fields become keys, and
 * {@code @JsonIgnore} is respected. Pass a DTO (or ignore back-references) for entities with cycles.
 *
 * <pre>
 * Map&lt;String,Object&gt; ctx = TemplateContext.builder().put("user", user).put("link", url).build();
 * </pre>
 */
public final class TemplateContext {

    private static final ObjectMapper MAPPER = new ObjectMapper()
            .findAndRegisterModules()
            .disable(SerializationFeature.FAIL_ON_EMPTY_BEANS)
            .disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS);

    private TemplateContext() {}

    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {
        private final Map<String, Object> values = new LinkedHashMap<>();

        public Builder put(String key, Object value) {
            values.put(key, normalize(value));
            return this;
        }

        public Map<String, Object> build() {
            return Collections.unmodifiableMap(new LinkedHashMap<>(values));
        }
    }

    @SuppressWarnings("unchecked")
    static Object normalize(Object v) {
        if (v == null) return null;
        if (v instanceof CharSequence || v instanceof Number || v instanceof Boolean || v instanceof Character) return v.toString();
        if (v instanceof Enum<?> e) return e.name();
        if (v instanceof java.util.UUID || v instanceof java.net.URI || v instanceof java.net.URL) return v.toString();
        if (v instanceof TemporalAccessor) return v.toString();
        if (v instanceof Date d) return d.toInstant().toString();
        if (v instanceof Map<?, ?> m) {
            Map<String, Object> out = new LinkedHashMap<>();
            m.forEach((k, val) -> out.put(String.valueOf(k), normalize(val)));
            return out;
        }
        if (v instanceof Iterable<?> it) {
            List<Object> out = new ArrayList<>();
            it.forEach(o -> out.add(normalize(o)));
            return out;
        }
        if (v.getClass().isArray() && v instanceof Object[] arr) {
            List<Object> out = new ArrayList<>();
            for (Object o : arr) out.add(normalize(o));
            return out;
        }
        try {
            return normalize(MAPPER.convertValue(v, Map.class));
        } catch (RuntimeException e) {
            throw new IllegalArgumentException("Cannot expose " + v.getClass().getSimpleName() + " as template data");
        }
    }
}
