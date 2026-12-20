package dev.tsk.auth.core.authz.engine;

import dev.tsk.auth.core.authz.rbac.Permission;
import dev.tsk.auth.core.authz.rebac.PrincipalRef;
import dev.tsk.auth.core.authz.rebac.ResourceRef;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

/**
 * The single, extensible input to {@link PolicyEngine#authorize(AuthorizationContext)}: who is
 * asking ({@link #principal()}), what they want to do ({@link #permission()}), and what they want
 * to do it to ({@link #resource()}, nullable for global-scope permissions). {@link #attributes()}
 * is an open map for ABAC conditions — populated server-side only (loaded entity fields, session
 * data), never bound directly from request bodies/query parameters, since these values gate
 * access decisions.
 */
public final class AuthorizationContext {

    private final PrincipalRef principal;
    private final Permission permission;
    private final ResourceRef resource;
    private final Map<String, Object> attributes;

    private AuthorizationContext(Builder b) {
        this.principal = b.principal;
        this.permission = b.permission;
        this.resource = b.resource;
        this.attributes = Collections.unmodifiableMap(new HashMap<>(b.attributes));
    }

    public PrincipalRef principal() { return principal; }
    public Permission permission() { return permission; }
    public ResourceRef resource() { return resource; }
    public Map<String, Object> attributes() { return attributes; }

    public static Builder builder() { return new Builder(); }

    public static final class Builder {
        private PrincipalRef principal;
        private Permission permission;
        private ResourceRef resource;
        private final Map<String, Object> attributes = new HashMap<>();

        public Builder principal(PrincipalRef principal) { this.principal = principal; return this; }
        public Builder permission(Permission permission) { this.permission = permission; return this; }
        public Builder permission(String permission) { this.permission = Permission.parse(permission); return this; }
        public Builder resource(ResourceRef resource) { this.resource = resource; return this; }
        public Builder attribute(String key, Object value) { this.attributes.put(key, value); return this; }
        public Builder attributes(Map<String, Object> attrs) {
            if (attrs != null) this.attributes.putAll(attrs);
            return this;
        }

        public AuthorizationContext build() {
            if (principal == null) throw new IllegalStateException("principal is required");
            if (permission == null) throw new IllegalStateException("permission is required");
            if (resource == null) resource = ResourceRef.global();
            return new AuthorizationContext(this);
        }
    }
}
