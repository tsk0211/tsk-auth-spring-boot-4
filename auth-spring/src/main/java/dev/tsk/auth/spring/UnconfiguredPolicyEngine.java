package dev.tsk.auth.spring;

import dev.tsk.auth.core.authz.engine.AuthorizationContext;
import dev.tsk.auth.core.authz.engine.AuthorizationDecision;
import dev.tsk.auth.core.authz.engine.PolicyEngine;

import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Registered only when no persistence adapter provides {@code RelationshipPort}/
 * {@code RolePermissionPort}/{@code PolicyPort}, so that {@code auth-spring-boot-starter} never
 * fails Spring Boot startup for apps that don't use {@code @Authorize} at all.
 *
 * Fail-closed: every decision is a denial. An app that adds {@code @Authorize} without also
 * wiring a full RBAC persistence adapter gets a clear, loud denial at call time instead of either
 * a startup crash (the previous behavior) or a silent bypass (which would happen if
 * {@code AuthorizeAspect} itself were made conditional on the missing ports).
 */
public class UnconfiguredPolicyEngine implements PolicyEngine {

    public static final String POLICY_ENGINE_NOT_CONFIGURED = "POLICY_ENGINE_NOT_CONFIGURED";

    private static final Logger log = Logger.getLogger(UnconfiguredPolicyEngine.class.getName());

    public UnconfiguredPolicyEngine() {
        log.log(Level.WARNING, "[tsk-auth] @Authorize is unusable: no persistence adapter provides "
                + "RelationshipPort/RolePermissionPort/PolicyPort. Every @Authorize check will be "
                + "denied until a persistence adapter (e.g. auth-adapter-jpa) is added.");
    }

    @Override
    public AuthorizationDecision authorize(AuthorizationContext ctx) {
        return AuthorizationDecision.deny(POLICY_ENGINE_NOT_CONFIGURED);
    }
}
