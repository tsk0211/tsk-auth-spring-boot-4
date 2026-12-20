package dev.tsk.auth.spring.authorize;

import dev.tsk.auth.core.authz.engine.PolicyEngine;
import org.aopalliance.intercept.MethodInvocation;
import org.aspectj.lang.ProceedingJoinPoint;
import org.aspectj.lang.reflect.MethodSignature;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContextHolder;

import java.lang.reflect.Method;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/** A signed-in caller meets an @Authorize the developer got wrong: the call is refused and the reason is named. */
class AuthorizeMistakesTest {

    static class Target {
        @Authorize(value = "project:read", resourceParam = "missing")
        public String wrongName(String projectId) { return "ok"; }

        @Authorize(value = "project:read", resourceParam = "projectId")
        public String nullable(String projectId) { return "ok"; }

        @Authorize(value = "not-a-permission")
        public String malformed() { return "ok"; }

        public String open() { return "ok"; }
    }

    private final PolicyEngine engine = mock(PolicyEngine.class);
    private final AuthorizeAspect aspect = new AuthorizeAspect(engine);

    @AfterEach
    void clear() {
        SecurityContextHolder.clearContext();
    }

    private static void signIn() {
        SecurityContextHolder.getContext().setAuthentication(UsernamePasswordAuthenticationToken.authenticated("u1", null,
                AuthorityUtils.createAuthorityList("ROLE_USER")));
    }

    private ProceedingJoinPoint call(String name, Class<?>[] types, Object... args) throws Throwable {
        Method method = Target.class.getMethod(name, types);
        MethodSignature signature = mock(MethodSignature.class);
        when(signature.getMethod()).thenReturn(method);
        when(signature.toShortString()).thenReturn(name);
        ProceedingJoinPoint jp = mock(ProceedingJoinPoint.class);
        when(jp.getSignature()).thenReturn(signature);
        when(jp.getArgs()).thenReturn(args);
        return jp;
    }

    private static Authorize on(String name, Class<?>... types) throws Exception {
        return Target.class.getMethod(name, types).getAnnotation(Authorize.class);
    }

    @Test
    void anUnknownResourceParameterIsAContextUnresolvedDenial() throws Throwable {
        signIn();
        assertThatThrownBy(() -> aspect.checkAuthorization(call("wrongName", new Class<?>[]{String.class}, "p1"),
                on("wrongName", String.class)))
                .isInstanceOf(PermissionDeniedException.class)
                .satisfies(e -> assertThat(e.getCause()).hasMessageContaining("No parameter named 'missing'"));
        verifyNoInteractions(engine);
    }

    @Test
    void aNullResourceOrAMalformedPermissionIsRefused() throws Throwable {
        signIn();
        assertThatThrownBy(() -> aspect.checkAuthorization(call("nullable", new Class<?>[]{String.class}, (Object) null),
                on("nullable", String.class)))
                .isInstanceOf(PermissionDeniedException.class)
                .satisfies(e -> assertThat(e.getCause()).hasMessageContaining("was null"));
        assertThatThrownBy(() -> aspect.checkAuthorization(call("malformed", new Class<?>[]{}), on("malformed")))
                .isInstanceOf(PermissionDeniedException.class);
        verifyNoInteractions(engine);
    }

    @Test
    void aMethodWithoutTheAnnotationRunsAsIs() throws Throwable {
        MethodInvocation invocation = mock(MethodInvocation.class);
        when(invocation.getMethod()).thenReturn(Target.class.getMethod("open"));
        when(invocation.getThis()).thenReturn(null);
        when(invocation.proceed()).thenReturn("ok");
        assertThat(aspect.invoke(invocation)).isEqualTo("ok");
        verifyNoInteractions(engine);
    }
}
