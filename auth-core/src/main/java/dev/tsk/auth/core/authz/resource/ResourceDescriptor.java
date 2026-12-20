package dev.tsk.auth.core.authz.resource;

import java.util.List;
import java.util.Set;

/**
 * Metadata for one {@link AuthResource}-annotated type, as discovered at startup: its resource
 * type string, the entity class, which field on that class holds the resource's own id, plus the
 * Resource + Action Registry's descriptive metadata — supported actions, declared parent type,
 * which actions inherit from an ancestor scope, and the ABAC attributes it exposes.
 */
public record ResourceDescriptor(
        String resourceType,
        Class<?> entityClass,
        String idFieldName,
        List<String> actions,
        String parentType,
        Set<String> inheritableActions,
        List<String> abacAttributes) {

    public ResourceDescriptor {
        if (resourceType == null || resourceType.isBlank()) {
            throw new IllegalArgumentException("resourceType must not be blank");
        }
        if (entityClass == null) {
            throw new IllegalArgumentException("entityClass must not be null");
        }
        if (idFieldName == null || idFieldName.isBlank()) {
            throw new IllegalArgumentException("idFieldName must not be blank");
        }
        actions = actions == null ? List.of() : List.copyOf(actions);
        parentType = (parentType == null || parentType.isBlank()) ? null : parentType;
        inheritableActions = inheritableActions == null ? Set.of() : Set.copyOf(inheritableActions);
        abacAttributes = abacAttributes == null ? List.of() : List.copyOf(abacAttributes);
    }

    /** Convenience constructor for types with no Registry metadata declared (legacy/minimal usage). */
    public ResourceDescriptor(String resourceType, Class<?> entityClass, String idFieldName) {
        this(resourceType, entityClass, idFieldName, List.of(), null, Set.of(), List.of());
    }

    /**
     * Whether {@code action} may be satisfied by a relationship granted on an ancestor resource.
     * {@link #actions()} empty means this type never opted into Registry metadata at all —
     * "not restricted," preserving the engine's original (pre-Registry) behavior so existing
     * consuming apps that only declare {@code @AuthResource(value=...)} are unaffected. Once a
     * type DOES declare {@link #actions()}, inheritance becomes explicit-allow-list: an action
     * inherits only if it's named in {@link #inheritableActions()} (or the {@code "*"} wildcard
     * entry is present) — an empty {@link #inheritableActions()} then means NONE of the declared
     * actions inherit, matching the spec's "Secrets require separate authorization" example,
     * where a type's mere existence in the Registry doesn't imply anything inherits by default.
     */
    public boolean isActionInheritable(String action) {
        if (actions.isEmpty()) {
            return true;
        }
        return inheritableActions.contains(action) || inheritableActions.contains("*");
    }

    /** Reflectively reads the id field from an instance of {@link #entityClass()}. */
    public String readId(Object instance) {
        try {
            var field = findField(entityClass, idFieldName);
            field.setAccessible(true);
            Object value = field.get(instance);
            return value == null ? null : value.toString();
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException(
                    "Could not read id field '" + idFieldName + "' from " + entityClass.getName(), e);
        }
    }

    private static java.lang.reflect.Field findField(Class<?> type, String name) throws NoSuchFieldException {
        Class<?> current = type;
        while (current != null) {
            try {
                return current.getDeclaredField(name);
            } catch (NoSuchFieldException e) {
                current = current.getSuperclass();
            }
        }
        throw new NoSuchFieldException(name);
    }
}
