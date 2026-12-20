package dev.tsk.auth.autoconfigure;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.autoconfigure.crypto.password.PasswordEncoderAutoConfiguration;
import dev.tsk.auth.core.authz.engine.DelegationGuard;
import dev.tsk.auth.core.authz.engine.PolicyEngine;
import dev.tsk.auth.core.authz.rbac.RolePermissionPort;
import dev.tsk.auth.core.authz.rebac.RelationshipPort;
import dev.tsk.auth.core.port.CredentialStore;
import dev.tsk.auth.core.port.SessionStore;
import dev.tsk.auth.core.port.SigningKeyStore;
import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.autoconfigure.orchestrator.AuthOrchestrator;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.security.autoconfigure.SecurityAutoConfiguration;
import org.springframework.boot.security.autoconfigure.web.servlet.ServletWebSecurityAutoConfiguration;
import org.springframework.boot.webmvc.autoconfigure.WebMvcAutoConfiguration;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.runner.AbstractApplicationContextRunner;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.servlet.HandlerExceptionResolver;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

/**
 * Starts the whole auto-configuration with only the store ports supplied, the way an app would,
 * so a missing bean or a wrong import order in the split configuration classes fails here.
 */
class AuthAutoConfigurationContextTest {

    private static final String SECRET =
            "tsk.auth.jwt.master-secret=MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";

    @Test
    void startsWithOnlyTheStores() {
        withStores(new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(PasswordEncoderAutoConfiguration.class, AuthAutoConfiguration.class)))
                .withBean(HandlerExceptionResolver.class, () -> mock(HandlerExceptionResolver.class))
                .run(ctx -> {
                    assertThat(ctx).hasNotFailed();
                    assertThat(ctx).hasSingleBean(AuthOrchestrator.class);
                });
    }

    @Test
    void buildsTheJwtSecurityChainWithoutTheOAuth2Client() {
        webRunner().withClassLoader(new FilteredClassLoader("org.springframework.security.oauth2.client"))
                .withPropertyValues("tsk.auth.security.enabled=true")
                .run(ctx -> {
                    assertThat(ctx).hasNotFailed();
                    assertThat(ctx).hasSingleBean(AuthJwtSecurityChainConfiguration.class);
                    assertThat(ctx).getBeans(SecurityFilterChain.class).isNotEmpty();
                });
    }

    @Test
    void buildsTheOAuth2SecurityChainWhenTheClientIsPresent() {
        webRunner().run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx).hasSingleBean(AuthOAuth2SecurityChainConfiguration.class);
            assertThat(ctx).doesNotHaveBean(AuthJwtSecurityChainConfiguration.class);
        });
    }

    @Test
    void buildsTheOpenDevChainWhenSecurityIsOff() {
        webRunner().withPropertyValues("tsk.auth.security.enabled=false", "spring.profiles.active=dev")
                .run(ctx -> {
                    assertThat(ctx).hasNotFailed();
                    assertThat(ctx).hasSingleBean(AuthDevSecurityChainConfiguration.class);
                    assertThat(ctx).doesNotHaveBean(AuthJwtSecurityChainConfiguration.class);
                });
    }

    @Test
    void refusesTheOpenDevChainOutsideADevProfile() {
        webRunner().withPropertyValues("tsk.auth.security.enabled=false")
                .run(ctx -> assertThat(ctx).hasFailed()
                        .getFailure().rootCause().hasMessageContaining("'dev' or 'local'"));
    }

    @Test
    void usesTheRedisBackedProtectionWhenAStringRedisTemplateExists() {
        withStores(new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(PasswordEncoderAutoConfiguration.class, AuthAutoConfiguration.class)))
                .withBean(HandlerExceptionResolver.class, () -> mock(HandlerExceptionResolver.class))
                .run(ctx -> {
                    assertThat(ctx).hasNotFailed();
                    assertThat(ctx.getBean(dev.tsk.auth.core.port.AttemptTracker.class))
                            .isInstanceOf(dev.tsk.auth.autoconfigure.security.RedisAttemptTracker.class);
                    assertThat(ctx.getBean(dev.tsk.auth.core.port.RateLimiter.class))
                            .isInstanceOf(dev.tsk.auth.autoconfigure.security.RedisRateLimiter.class);
                    assertThat(ctx.getBean(dev.tsk.auth.core.port.AuthStateStore.class))
                            .isInstanceOf(dev.tsk.auth.autoconfigure.store.RedisAuthStateStore.class);
                });
    }

    /** spring-data-redis on the classpath (it is, here) but no template: start, and fall back instead of failing. */
    @Test
    void fallsBackWhenRedisIsOnTheClasspathButThereIsNoTemplate() {
        withStores(new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(PasswordEncoderAutoConfiguration.class, AuthAutoConfiguration.class)), false)
                .withBean(HandlerExceptionResolver.class, () -> mock(HandlerExceptionResolver.class))
                .run(ctx -> {
                    assertThat(ctx).hasNotFailed();
                    assertThat(ctx.getBean(dev.tsk.auth.core.port.AttemptTracker.class))
                            .isInstanceOf(dev.tsk.auth.autoconfigure.security.InMemoryAttemptTracker.class);
                    assertThat(ctx.getBean(dev.tsk.auth.core.port.RateLimiter.class))
                            .isInstanceOf(dev.tsk.auth.autoconfigure.security.InMemoryRateLimiter.class);
                    assertThat(ctx.getBean(dev.tsk.auth.core.port.AuthStateStore.class))
                            .isInstanceOf(dev.tsk.auth.autoconfigure.store.JdbcAuthStateStore.class);
                });
    }

    private static WebApplicationContextRunner webRunner() {
        return withStores(new WebApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(WebMvcAutoConfiguration.class, SecurityAutoConfiguration.class, ServletWebSecurityAutoConfiguration.class,
                        PasswordEncoderAutoConfiguration.class, AuthAutoConfiguration.class, AuthSecurityAutoConfiguration.class)));
    }

    private static <R extends AbstractApplicationContextRunner<R, ?, ?>> R withStores(R runner) {
        return withStores(runner, true);
    }

    private static <R extends AbstractApplicationContextRunner<R, ?, ?>> R withStores(R runner, boolean redisTemplate) {
        R withRedis = redisTemplate ? runner.withBean(StringRedisTemplate.class, () -> mock(StringRedisTemplate.class)) : runner;
        return withRedis
                .withBean(JdbcTemplate.class, () -> mock(JdbcTemplate.class))
                .withBean(ObjectMapper.class, ObjectMapper::new)
                .withBean(SigningKeyStore.class, InMemorySigningKeyStore::new)
                .withBean(SessionStore.class, () -> mock(SessionStore.class))
                .withBean(UserStore.class, () -> mock(UserStore.class))
                .withBean(CredentialStore.class, () -> mock(CredentialStore.class))
                .withBean(RelationshipPort.class, () -> mock(RelationshipPort.class))
                .withBean(RolePermissionPort.class, () -> mock(RolePermissionPort.class))
                .withBean(PolicyEngine.class, () -> mock(PolicyEngine.class))
                .withBean(DelegationGuard.class, () -> mock(DelegationGuard.class))
                .withPropertyValues(SECRET);
    }
}
