package dev.tsk.auth.spring.authorize;

import dev.tsk.auth.core.authz.engine.AuthorizationContext;
import dev.tsk.auth.core.authz.engine.AuthorizationDecision;
import dev.tsk.auth.core.authz.engine.PolicyEngine;
import dev.tsk.auth.core.authz.rbac.Permission;
import dev.tsk.auth.core.authz.rebac.PrincipalRef;
import dev.tsk.auth.core.authz.rebac.ResourceRef;
import org.aopalliance.intercept.MethodInterceptor;
import org.aopalliance.intercept.MethodInvocation;
import org.aspectj.lang.ProceedingJoinPoint;
import org.aspectj.lang.reflect.MethodSignature;
import org.springframework.aop.support.AopUtils;
import org.springframework.core.DefaultParameterNameDiscoverer;
import org.springframework.core.ParameterNameDiscoverer;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;

import java.lang.reflect.Method;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * The {@link Authorize} check: resolves an {@link AuthorizationContext} and consults the {@link PolicyEngine} before the
 * annotated method runs. Fail-closed by construction — any failure resolving the principal, permission, or resource is
 * itself a denial, never allowed to fall through to the method body.
 *
 * <p>Applied through {@link AuthorizeAdvisor}, which matches {@code @Authorize} on the implementing method <i>or</i> on the
 * interface method it implements (an AspectJ {@code @annotation(..)} pointcut only sees the former, so an annotated
 * interface method used to be skipped). {@link AuthorizeUsageValidator} refuses to start an application that puts
 * {@code @Authorize} where a proxy cannot reach it (private, final or static methods).
 */
public class AuthorizeAspect implements MethodInterceptor {

    private static final Logger log = Logger.getLogger(AuthorizeAspect.class.getName());

    private final PolicyEngine policyEngine;
    private final ParameterNameDiscoverer parameterNameDiscoverer = new DefaultParameterNameDiscoverer();

    public AuthorizeAspect(PolicyEngine policyEngine) {
        this.policyEngine = policyEngine;
    }

    @Override
    public Object invoke(MethodInvocation invocation) throws Throwable {
        Class<?> targetClass = invocation.getThis() != null ? AopUtils.getTargetClass(invocation.getThis()) : null;
        Method method = AuthorizeAnnotations.mostSpecific(invocation.getMethod(), targetClass);
        Authorize authorize = AuthorizeAnnotations.find(invocation.getMethod(), targetClass);
        if (authorize == null) {
            return invocation.proceed();   // the pointcut only matches annotated methods; defensive
        }
        check(method, invocation.getArguments(), authorize, invocation.getMethod().toGenericString());
        return invocation.proceed();
    }

    /**
     * The same check for a caller that drives it with an AspectJ join point (kept for applications that registered this
     * class as an aspect themselves).
     */
    public Object checkAuthorization(ProceedingJoinPoint joinPoint, Authorize authorize) throws Throwable {
        Method method = ((MethodSignature) joinPoint.getSignature()).getMethod();
        check(method, joinPoint.getArgs(), authorize, joinPoint.getSignature().toShortString());
        return joinPoint.proceed();
    }

    /** Throws when the call is not allowed; returns normally when it may proceed. */
    void check(Method method, Object[] args, Authorize authorize, String where) {
        AuthorizationContext ctx;
        try {
            ctx = buildContext(method, args, authorize);
        } catch (RuntimeException e) {
            // Any failure to even build the context (missing principal, bad permission string,
            // unresolvable resource param) is a denial, not a 500 — fail-closed per the pipeline's
            // "missing/invalid/insufficient info => DENY" contract.
            Authentication current = SecurityContextHolder.getContext().getAuthentication();
            if (current == null || current.getName() == null) {
                // Not signed in: the exception advice answers 401; nothing about the permission is exposed.
                throw new AccessDeniedException("Authorization context could not be resolved", e);
            }
            // A signed-in caller was refused only because the annotation could not be evaluated —
            // that is a developer mistake (missing -parameters, wrong resourceParam, malformed
            // permission), not a real denial, and the client's 403 cannot say so.
            log.log(Level.WARNING, "[tsk-auth] @Authorize(\"" + authorize.value() + "\") on "
                    + where + " could not be evaluated, denying: " + e.getMessage(), e);
            PermissionDeniedException denied = new PermissionDeniedException(authorize.value(), "CONTEXT_UNRESOLVED");
            denied.initCause(e);
            throw denied;
        }

        // An API key acts as its owner, so the policy engine alone would grant it everything the owner can do —
        // making its scopes decorative. A key must additionally be inside its own scopes.
        if (!scopesPermit(SecurityContextHolder.getContext().getAuthentication(), authorize.value())) {
            throw new PermissionDeniedException(authorize.value(), "API_KEY_SCOPE");
        }

        AuthorizationDecision decision = policyEngine.authorize(ctx);
        if (!decision.allowed()) {
            // Carries the required permission for the error response; the reason code stays server-side.
            throw new PermissionDeniedException(authorize.value(), decision.reasonCode());
        }
    }

    /** The prefix ApiKeyAuthFilter puts on a key's scopes. Only API-key principals carry authorities like this. */
    static final String SCOPE_PREFIX = "SCOPE_";

    /**
     * True for a normal (user) principal; for an API-key principal, true only if one of its scopes covers
     * {@code permission}: {@code *} / {@code all} (unrestricted), {@code resource:action} exactly, or
     * {@code resource:*}. {@code SCOPE_none} (a key stored with an empty scope list) covers nothing.
     */
    static boolean scopesPermit(Authentication authentication, String permission) {
        if (authentication == null) return true;   // no principal is rejected by buildContext before this runs
        boolean isApiKey = false;
        for (GrantedAuthority a : authentication.getAuthorities()) {
            String name = a.getAuthority();
            if (name == null || !name.startsWith(SCOPE_PREFIX)) continue;
            isApiKey = true;
            String scope = name.substring(SCOPE_PREFIX.length());
            if (scope.equals("*") || scope.equals("all") || scope.equals(permission)) return true;
            if (scope.endsWith(":*") && permission.startsWith(scope.substring(0, scope.length() - 1))) return true;
        }
        return !isApiKey;
    }

    private AuthorizationContext buildContext(Method method, Object[] args, Authorize authorize) {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null || authentication.getName() == null) {
            throw new IllegalStateException("No authenticated principal in SecurityContext");
        }

        Permission permission = Permission.parse(authorize.value());

        AuthorizationContext.Builder builder = AuthorizationContext.builder()
                .principal(PrincipalRef.user(authentication.getName()))
                .permission(permission);

        if (!authorize.resourceParam().isBlank()) {
            String resourceId = resolveResourceParam(method, args, authorize.resourceParam());
            String resourceType = authorize.resourceType().isBlank()
                    ? permission.resource()
                    : authorize.resourceType();
            builder.resource(ResourceRef.of(resourceType, resourceId));
        }

        return builder.build();
    }

    private String resolveResourceParam(Method method, Object[] args, String paramName) {
        String[] names = parameterNameDiscoverer.getParameterNames(method);

        if (names == null) {
            throw new IllegalStateException(
                    "Could not discover parameter names for " + method + " (compile with -parameters)");
        }
        for (int i = 0; i < names.length; i++) {
            if (paramName.equals(names[i])) {
                Object value = args[i];
                if (value == null) {
                    throw new IllegalStateException("Resource parameter '" + paramName + "' was null");
                }
                return value.toString();
            }
        }
        throw new IllegalStateException("No parameter named '" + paramName + "' on " + method);
    }
}
