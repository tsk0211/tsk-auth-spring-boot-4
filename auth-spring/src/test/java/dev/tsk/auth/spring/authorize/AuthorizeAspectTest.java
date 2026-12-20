package dev.tsk.auth.spring.authorize;

import dev.tsk.auth.core.authz.engine.AuthorizationContext;
import dev.tsk.auth.core.authz.engine.AuthorizationDecision;
import dev.tsk.auth.core.authz.engine.PolicyEngine;
import org.aspectj.lang.ProceedingJoinPoint;
import org.aspectj.lang.reflect.MethodSignature;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import java.lang.reflect.Method;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class AuthorizeAspectTest {

    static class Target {
        @Authorize(value = "project:read", resourceParam = "projectId")
        public String getProject(String projectId) { return "ok"; }

        @Authorize(value = "identity:role-assign")
        public String globalAction() { return "ok"; }
    }

    @AfterEach
    void clearSecurityContext() {
        SecurityContextHolder.clearContext();
    }

    private ProceedingJoinPoint joinPointFor(String methodName, Object... args) throws Throwable {
        Method target = Target.class.getMethod(methodName,
                java.util.Arrays.stream(args).map(a -> String.class).toArray(Class[]::new));
        MethodSignature signature = mock(MethodSignature.class);
        when(signature.getMethod()).thenReturn(target);
        ProceedingJoinPoint joinPoint = mock(ProceedingJoinPoint.class);
        when(joinPoint.getSignature()).thenReturn(signature);
        when(joinPoint.getArgs()).thenReturn(args);
        when(joinPoint.proceed()).thenReturn("ok");
        return joinPoint;
    }

    @Test
    void allowDecision_proceedsToMethodBody() throws Throwable {
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken("alice", null, List.of()));
        PolicyEngine engine = mock(PolicyEngine.class);
        when(engine.authorize(any())).thenReturn(AuthorizationDecision.allow());

        ProceedingJoinPoint jp = joinPointFor("getProject", "px");
        Authorize authorize = Target.class.getMethod("getProject", String.class).getAnnotation(Authorize.class);

        Object result = new AuthorizeAspect(engine).checkAuthorization(jp, authorize);

        assertThat(result).isEqualTo("ok");
        verify(jp).proceed();
    }

    @Test
    void denyDecision_throwsAccessDenied_neverCallsMethodBody() throws Throwable {
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken("alice", null, List.of()));
        PolicyEngine engine = mock(PolicyEngine.class);
        when(engine.authorize(any())).thenReturn(AuthorizationDecision.deny(AuthorizationDecision.NO_RELATIONSHIP));

        ProceedingJoinPoint jp = joinPointFor("getProject", "px");
        Authorize authorize = Target.class.getMethod("getProject", String.class).getAnnotation(Authorize.class);

        assertThatThrownBy(() -> new AuthorizeAspect(engine).checkAuthorization(jp, authorize))
                .isInstanceOf(AccessDeniedException.class);
    }

    @Test
    void denyDecision_carriesTheRequiredPermissionAndTheEnginesReason() throws Throwable {
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken("alice", null, List.of()));
        PolicyEngine engine = mock(PolicyEngine.class);
        when(engine.authorize(any())).thenReturn(AuthorizationDecision.deny(AuthorizationDecision.EXPLICIT_DENY));

        ProceedingJoinPoint jp = joinPointFor("getProject", "px");
        Authorize authorize = Target.class.getMethod("getProject", String.class).getAnnotation(Authorize.class);

        assertThatThrownBy(() -> new AuthorizeAspect(engine).checkAuthorization(jp, authorize))
                .isInstanceOfSatisfying(PermissionDeniedException.class, e -> {
                    assertThat(e.permission()).isEqualTo(authorize.value());
                    assertThat(e.reasonCode()).isEqualTo(AuthorizationDecision.EXPLICIT_DENY);
                });
    }

    @Test
    void contextFailure_isAPlainAccessDenied_notAPermissionDenial() throws Throwable {
        PolicyEngine engine = mock(PolicyEngine.class);    // no authentication in the SecurityContext
        ProceedingJoinPoint jp = joinPointFor("globalAction");
        Authorize authorize = Target.class.getMethod("globalAction").getAnnotation(Authorize.class);

        assertThatThrownBy(() -> new AuthorizeAspect(engine).checkAuthorization(jp, authorize))
                .isInstanceOf(AccessDeniedException.class)
                .isNotInstanceOf(PermissionDeniedException.class);
    }

    // ── API keys: an API-key principal carries SCOPE_ authorities and may only do what they cover ──

    private void authenticateAs(String user, String... authorities) {
        SecurityContextHolder.getContext().setAuthentication(new UsernamePasswordAuthenticationToken(
                user, null, java.util.Arrays.stream(authorities)
                        .map(org.springframework.security.core.authority.SimpleGrantedAuthority::new).toList()));
    }

    private Object runProjectRead(PolicyEngine engine) throws Throwable {
        ProceedingJoinPoint jp = joinPointFor("getProject", "px");
        Authorize authorize = Target.class.getMethod("getProject", String.class).getAnnotation(Authorize.class);
        return new AuthorizeAspect(engine).checkAuthorization(jp, authorize);
    }

    @Test
    void apiKeyWithTheExactScopeIsAllowedByTheEngineAsUsual() throws Throwable {
        authenticateAs("alice", "SCOPE_project:read");
        PolicyEngine engine = mock(PolicyEngine.class);
        when(engine.authorize(any())).thenReturn(AuthorizationDecision.allow());
        runProjectRead(engine);
        verify(engine).authorize(any());
    }

    @Test
    void apiKeyWithAWildcardScopeForTheResourceIsAllowed() throws Throwable {
        authenticateAs("alice", "SCOPE_project:*");
        PolicyEngine engine = mock(PolicyEngine.class);
        when(engine.authorize(any())).thenReturn(AuthorizationDecision.allow());
        runProjectRead(engine);
        verify(engine).authorize(any());
    }

    @Test
    void apiKeyWithStarOrAllIsUnrestricted() throws Throwable {
        for (String scope : List.of("SCOPE_*", "SCOPE_all")) {
            authenticateAs("alice", scope);
            PolicyEngine engine = mock(PolicyEngine.class);
            when(engine.authorize(any())).thenReturn(AuthorizationDecision.allow());
            runProjectRead(engine);
            verify(engine).authorize(any());
        }
    }

    @Test
    void apiKeyOutsideItsScopesIsDeniedEvenThoughItsOwnerWouldBeAllowed() throws Throwable {
        authenticateAs("alice", "SCOPE_project:write", "SCOPE_billing:*");
        PolicyEngine engine = mock(PolicyEngine.class);
        when(engine.authorize(any())).thenReturn(AuthorizationDecision.allow());   // the OWNER could do this

        assertThatThrownBy(() -> runProjectRead(engine))
                .isInstanceOfSatisfying(PermissionDeniedException.class, e -> {
                    assertThat(e.permission()).isEqualTo("project:read");
                    assertThat(e.reasonCode()).isEqualTo("API_KEY_SCOPE");
                });
        verify(engine, org.mockito.Mockito.never()).authorize(any());
    }

    @Test
    void aWildcardScopeForAnotherResourceDoesNotLeak() throws Throwable {
        authenticateAs("alice", "SCOPE_projectile:*");           // shares a prefix with "project" but is a different resource
        PolicyEngine engine = mock(PolicyEngine.class);
        when(engine.authorize(any())).thenReturn(AuthorizationDecision.allow());
        assertThatThrownBy(() -> runProjectRead(engine)).isInstanceOf(PermissionDeniedException.class);
    }

    @Test
    void aKeyStoredWithAnEmptyScopeListCanDoNothing() throws Throwable {
        authenticateAs("alice", "SCOPE_none");
        PolicyEngine engine = mock(PolicyEngine.class);
        when(engine.authorize(any())).thenReturn(AuthorizationDecision.allow());
        assertThatThrownBy(() -> runProjectRead(engine)).isInstanceOf(PermissionDeniedException.class);
    }

    @Test
    void aNormalUserWithoutScopeAuthoritiesIsNotAffected() throws Throwable {
        authenticateAs("alice", "ROLE_ADMIN", "identity:user-read");
        PolicyEngine engine = mock(PolicyEngine.class);
        when(engine.authorize(any())).thenReturn(AuthorizationDecision.allow());
        runProjectRead(engine);
        verify(engine).authorize(any());
    }

    @Test
    void resourceIdComesFromBoundMethodArgument_notRawRequestData() throws Throwable {
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken("alice", null, List.of()));
        PolicyEngine engine = mock(PolicyEngine.class);
        when(engine.authorize(any())).thenReturn(AuthorizationDecision.allow());

        ProceedingJoinPoint jp = joinPointFor("getProject", "px");
        Authorize authorize = Target.class.getMethod("getProject", String.class).getAnnotation(Authorize.class);

        new AuthorizeAspect(engine).checkAuthorization(jp, authorize);

        org.mockito.ArgumentCaptor<AuthorizationContext> captor =
                org.mockito.ArgumentCaptor.forClass(AuthorizationContext.class);
        verify(engine).authorize(captor.capture());
        assertThat(captor.getValue().resource().resourceId()).isEqualTo("px");
        assertThat(captor.getValue().resource().resourceType()).isEqualTo("project");
    }

    @Test
    void noAuthentication_deniesBeforeCallingEngine() throws Throwable {
        PolicyEngine engine = mock(PolicyEngine.class);
        ProceedingJoinPoint jp = joinPointFor("globalAction");
        Authorize authorize = Target.class.getMethod("globalAction").getAnnotation(Authorize.class);

        assertThatThrownBy(() -> new AuthorizeAspect(engine).checkAuthorization(jp, authorize))
                .isInstanceOf(AccessDeniedException.class);
    }
}
