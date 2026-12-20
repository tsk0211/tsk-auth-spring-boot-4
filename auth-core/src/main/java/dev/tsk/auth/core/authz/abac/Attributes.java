package dev.tsk.auth.core.authz.abac;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

/**
 * A read-only, typed bag of attributes about an actor or a resource, used to evaluate ABAC
 * {@link Condition}s (e.g. {@code actor.tenantId}, {@code resource.status}). Never populated from
 * client-supplied request data by the engine itself — {@link AttributeSource} implementations are
 * responsible for sourcing values server-side (loaded entity fields, session data), never from a
 * request body/query parameter, since these values gate access decisions.
 */
public final class Attributes {

    private static final Attributes EMPTY = new Attributes(Map.of());

    private final Map<String, Object> values;

    private Attributes(Map<String, Object> values) {
        this.values = Collections.unmodifiableMap(new HashMap<>(values));
    }

    public static Attributes of(Map<String, Object> values) {
        return values == null || values.isEmpty() ? EMPTY : new Attributes(values);
    }

    public static Attributes empty() {
        return EMPTY;
    }

    public Object get(String key) {
        return values.get(key);
    }

    public String getString(String key) {
        Object v = values.get(key);
        return v == null ? null : v.toString();
    }

    public Boolean getBoolean(String key) {
        Object v = values.get(key);
        if (v instanceof Boolean b) {
            return b;
        }
        return v == null ? null : Boolean.parseBoolean(v.toString());
    }

    public boolean has(String key) {
        return values.containsKey(key);
    }

    public Map<String, Object> asMap() {
        return values;
    }
}
