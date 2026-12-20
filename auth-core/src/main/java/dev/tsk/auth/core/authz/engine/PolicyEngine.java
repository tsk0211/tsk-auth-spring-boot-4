package dev.tsk.auth.core.authz.engine;

/**
 * Composes RBAC, ReBAC, and ABAC into a single ALLOW/DENY decision. Fail-closed: missing,
 * invalid, or insufficient information (unknown role, no relationship, failed condition, a port
 * throwing) must all result in {@link AuthorizationDecision#deny(String)}, never
 * {@link AuthorizationDecision#allow()} by default.
 */
public interface PolicyEngine {

    AuthorizationDecision authorize(AuthorizationContext ctx);
}
