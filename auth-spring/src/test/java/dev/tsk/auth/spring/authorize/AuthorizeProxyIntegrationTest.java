package dev.tsk.auth.spring.authorize;

import dev.tsk.auth.core.authz.engine.AuthorizationDecision;
import dev.tsk.auth.core.authz.engine.PolicyEngine;
import dev.tsk.auth.spring.AuthSpringAutoConfiguration;
import org.aopalliance.intercept.MethodInterceptor;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.aop.framework.ProxyFactory;
import org.springframework.aop.support.AbstractPointcutAdvisor;
import org.springframework.aop.support.StaticMethodMatcherPointcut;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import java.lang.reflect.Method;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * {@code @Authorize} through real Spring proxies, the way an application meets it — not a mocked join point.
 * The engine allows only principal "alice".
 */
class AuthorizeProxyIntegrationTest {

    interface ProjectApi {
        @Authorize(value = "project:read", resourceParam = "projectId")
        String read(String projectId);
    }

    /** Annotated only on the interface: this used to run unchecked. */
    static class ProjectService implements ProjectApi {
        @Override
        public String read(String projectId) { return "read " + projectId; }

        @Authorize("project:update")
        public String update() { return "updated"; }

        @Authorize("project:update")
        protected String internal() { return "internal"; }

        public String open() { return "open"; }
    }

    static class FinalMethodService {
        @Authorize("project:delete")
        public final String delete() { return "deleted"; }
    }

    static class PrivateMethodService {
        public String run() { return secret(); }

        @Authorize("project:delete")
        private String secret() { return "secret"; }
    }

    static final PolicyEngine ALICE_ONLY = ctx -> "alice".equals(ctx.principal().principalId())
            ? AuthorizationDecision.allow()
            : AuthorizationDecision.deny(AuthorizationDecision.NO_ROLE_PERMISSION);

    @Configuration(proxyBeanMethods = false)
    static class AppConfig {
        @Bean PolicyEngine policyEngine() { return ALICE_ONLY; }
        @Bean ProjectService projectService() { return new ProjectService(); }
    }

    /** Stands in for @Transactional / @Cacheable: default (lowest) precedence, counts calls that reach it. */
    @Configuration(proxyBeanMethods = false)
    static class InnerAdviceConfig {
        static final AtomicInteger reached = new AtomicInteger();

        @Bean
        static AbstractPointcutAdvisor innerAdvice() {
            AbstractPointcutAdvisor advisor = new AbstractPointcutAdvisor() {
                @Override public org.springframework.aop.Pointcut getPointcut() {
                    return new StaticMethodMatcherPointcut() {
                        @Override public boolean matches(Method m, Class<?> c) { return ProjectService.class.isAssignableFrom(c); }
                    };
                }
                @Override public org.aopalliance.aop.Advice getAdvice() {
                    return (MethodInterceptor) inv -> { reached.incrementAndGet(); return inv.proceed(); };
                }
            };
            advisor.setOrder(Ordered.LOWEST_PRECEDENCE);
            return advisor;
        }
    }

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(AuthSpringAutoConfiguration.class))
            .withUserConfiguration(AppConfig.class);

    @AfterEach
    void clear() {
        SecurityContextHolder.clearContext();
        InnerAdviceConfig.reached.set(0);
    }

    private static void signIn(String user) {
        SecurityContextHolder.getContext().setAuthentication(new UsernamePasswordAuthenticationToken(user, null, List.of()));
    }

    @Test
    void interfaceAnnotation_isEnforcedOnTheClassProxy() {
        runner.run(ctx -> {
            ProjectService service = ctx.getBean(ProjectService.class);
            signIn("mallory");
            assertThatThrownBy(() -> service.read("p1")).isInstanceOf(PermissionDeniedException.class);
            signIn("alice");
            assertThat(service.read("p1")).isEqualTo("read p1");
        });
    }

    @Test
    void publicAndProtectedMethods_areEnforced_unannotatedOnesAreLeftAlone() {
        runner.run(ctx -> {
            ProjectService service = ctx.getBean(ProjectService.class);
            signIn("mallory");
            assertThatThrownBy(service::update).isInstanceOf(PermissionDeniedException.class);
            assertThatThrownBy(service::internal).isInstanceOf(PermissionDeniedException.class);
            assertThat(service.open()).isEqualTo("open");
        });
    }

    @Test
    void notSignedIn_isDenied() {
        runner.run(ctx -> assertThatThrownBy(() -> ctx.getBean(ProjectService.class).update())
                .isInstanceOf(org.springframework.security.access.AccessDeniedException.class));
    }

    @Test
    void refusedCall_neverReachesTransactionOrCacheAdvice() {
        runner.withUserConfiguration(InnerAdviceConfig.class).run(ctx -> {
            ProjectService service = ctx.getBean(ProjectService.class);
            signIn("mallory");
            assertThatThrownBy(service::update).isInstanceOf(PermissionDeniedException.class);
            assertThat(InnerAdviceConfig.reached).hasValue(0);
            signIn("alice");
            service.update();
            assertThat(InnerAdviceConfig.reached).hasValue(1);
        });
    }

    @Test
    void interfaceAnnotation_isEnforcedOnAJdkProxyToo() {
        AuthorizeAspect aspect = new AuthorizeAspect(ALICE_ONLY);
        ProxyFactory factory = new ProxyFactory(new ProjectService());
        factory.setInterfaces(ProjectApi.class);
        factory.addAdvisor(new AuthorizeAdvisor(() -> aspect));
        ProjectApi api = (ProjectApi) factory.getProxy();

        signIn("mallory");
        assertThatThrownBy(() -> api.read("p1")).isInstanceOf(PermissionDeniedException.class);
        signIn("alice");
        assertThat(api.read("p1")).isEqualTo("read p1");
    }

    @Test
    void finalMethod_failsStartup() {
        runner.withBean(FinalMethodService.class).run(ctx -> assertThat(ctx).hasFailed()
                .getFailure().rootCause().hasMessageContaining("FinalMethodService.delete()"));
    }

    @Test
    void privateMethod_failsStartup() {
        runner.withBean(PrivateMethodService.class).run(ctx -> assertThat(ctx).hasFailed()
                .getFailure().rootCause().hasMessageContaining("PrivateMethodService.secret()"));
    }

    @Test
    void lenientMode_startsAndOnlyWarns() {
        runner.withPropertyValues("tsk.auth.authorize.strict=false").withBean(PrivateMethodService.class)
                .run(ctx -> assertThat(ctx).hasNotFailed());
    }

    @Test
    void customOrder_isApplied() {
        runner.withPropertyValues("tsk.auth.authorize.order=42")
                .run(ctx -> assertThat(ctx.getBean(AuthorizeAdvisor.class).getOrder()).isEqualTo(42));
    }
}
