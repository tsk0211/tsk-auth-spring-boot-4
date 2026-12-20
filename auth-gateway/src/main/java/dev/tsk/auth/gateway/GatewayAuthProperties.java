package dev.tsk.auth.gateway;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Configuration for the tsk-auth gateway JWT filter.
 *
 * Minimal required config:
 *   tsk.auth.gateway.jwks-url=http://auth-service/.well-known/jwks.json
 *
 * All other properties have safe defaults.
 *
 * {@code ignoreUnknownFields = false}: an unrecognised key under {@code tsk.auth.gateway} fails
 * startup instead of being silently dropped. Spring's default (ignore) hid a real bug — after
 * {@code user-role-header} was renamed to {@code user-global-roles-header}, configs still carrying
 * the old key bound to nothing and silently reverted to the default header name, with no error, no
 * warning, and no log line, on a security-relevant setting. This prefix is small and stable enough
 * that strict binding costs nothing; the much broader {@code tsk.auth.*} tree is deliberately left
 * lenient.
 */
@ConfigurationProperties(prefix = "tsk.auth.gateway", ignoreUnknownFields = false)
public class GatewayAuthProperties {

    /**
     * JWKS endpoint exposed by the auth service.
     * Example: http://auth-service/.well-known/jwks.json
     *
     * Required when no KeyProvider bean is present in the application context.
     * If a KeyProvider bean IS present, this is ignored.
     */
    private String jwksUrl;

    /**
     * How long to cache the JWKS response (seconds). Default: 3600 (1 hour).
     * Set lower in dev environments or when doing frequent key rotation.
     */
    private long jwksCacheSeconds = 3600;

    /**
     * Downstream header name carrying the authenticated user ID. Default: X-User-Id.
     */
    private String userIdHeader = "X-User-Id";

    /**
     * Downstream header name carrying the user's GLOBAL-scope roles (comma-separated). Default:
     * X-User-Global-Roles. Resource-scoped access is never pushed through gateway headers —
     * downstream services with a PolicyEngine configured query RelationshipPort/RolePermissionPort
     * directly for those decisions, so this header only needs to carry the small, coarse set of
     * roles legitimately global in scope (e.g. platform admin).
     */
    private String userGlobalRolesHeader = "X-User-Global-Roles";

    /**
     * Downstream header carrying whether the user's email is verified ("true" or "false", from the token's
     * {@code email_verified} claim). Default: X-User-Email-Verified. A caller-supplied value is always removed first.
     */
    private String emailVerifiedHeader = "X-User-Email-Verified";

    /**
     * Remove the identity headers from every incoming request, whichever route it takes (see
     * {@link StripIdentityHeadersGlobalFilter}). Default true.
     */
    private boolean stripIdentityHeaders = true;

    public boolean isStripIdentityHeaders() { return stripIdentityHeaders; }
    public void setStripIdentityHeaders(boolean v) { this.stripIdentityHeaders = v; }

    public String getEmailVerifiedHeader() { return emailVerifiedHeader; }
    public void setEmailVerifiedHeader(String emailVerifiedHeader) { this.emailVerifiedHeader = emailVerifiedHeader; }

    public String getJwksUrl() { return jwksUrl; }
    public void setJwksUrl(String jwksUrl) { this.jwksUrl = jwksUrl; }

    public long getJwksCacheSeconds() { return jwksCacheSeconds; }
    public void setJwksCacheSeconds(long jwksCacheSeconds) { this.jwksCacheSeconds = jwksCacheSeconds; }

    public String getUserIdHeader() { return userIdHeader; }
    public void setUserIdHeader(String userIdHeader) { this.userIdHeader = userIdHeader; }

    public String getUserGlobalRolesHeader() { return userGlobalRolesHeader; }
    public void setUserGlobalRolesHeader(String v) { this.userGlobalRolesHeader = v; }
}
