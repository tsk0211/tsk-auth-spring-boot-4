package dev.tsk.auth.core.authz.rebac;

/**
 * Identifies a single resource instance: its {@link dev.tsk.auth.core.authz.resource.AuthResource}
 * type plus its own id. {@code "GLOBAL"/"*"} is the reserved system-wide resource used for
 * platform-level (non-resource-scoped) permissions.
 */
public record ResourceRef(String resourceType, String resourceId) {

    public static final String GLOBAL_TYPE = "GLOBAL";
    public static final String GLOBAL_ID = "*";

    public ResourceRef {
        if (resourceType == null || resourceType.isBlank()) {
            throw new IllegalArgumentException("resourceType must not be blank");
        }
        if (resourceId == null || resourceId.isBlank()) {
            throw new IllegalArgumentException("resourceId must not be blank");
        }
    }

    public static ResourceRef of(String resourceType, String resourceId) {
        return new ResourceRef(resourceType, resourceId);
    }

    public static ResourceRef global() {
        return new ResourceRef(GLOBAL_TYPE, GLOBAL_ID);
    }

    public boolean isGlobal() {
        return GLOBAL_TYPE.equals(resourceType);
    }
}
