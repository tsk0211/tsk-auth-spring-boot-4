package dev.tsk.auth.notifications.config;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.core.model.EventSeverity;
import dev.tsk.auth.core.notify.EmailAlertPolicy;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.NotificationPort;
import dev.tsk.auth.core.port.SessionStore;
import dev.tsk.auth.notifications.controller.NotificationApi;
import dev.tsk.auth.notifications.publisher.DbNotificationEventPublisher;
import dev.tsk.auth.notifications.support.NotificationFilter;
import jakarta.persistence.EntityManager;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

/**
 * The module must work when JPA is absent — i.e. on Mongo, whose NotificationPort comes from auth-adapter-mongo.
 * It used to switch itself off entirely in that case, so Mongo apps silently got no controller or publisher.
 * JPA classes are hidden from the context here to stand in for a Mongo-only application.
 */
class NotificationsAutoConfigurationTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withClassLoader(new FilteredClassLoader(EntityManager.class))
            .withConfiguration(AutoConfigurations.of(NotificationsAutoConfiguration.class))
            .withBean(NotificationPort.class, () -> mock(NotificationPort.class))
            .withBean(SessionStore.class, () -> mock(SessionStore.class))
            .withBean(ObjectMapper.class, ObjectMapper::new);

    @Test
    void withoutJpaTheControllerFilterAndEmailPolicyAreStillRegistered() {
        runner.run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx).hasSingleBean(NotificationApi.class);
            assertThat(ctx).hasSingleBean(NotificationFilter.class);
            assertThat(ctx.getBean(EmailAlertPolicy.class).defaultThreshold()).isEqualTo(EventSeverity.MEDIUM);
        });
    }

    @Test
    void theDirectDbPublisherIsRegisteredWhenEnabledAndUsesTheFilter() {
        runner.withPropertyValues("tsk.auth.notifications.enabled=true").run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx.getBean(AuthEventPublisher.class)).isInstanceOf(DbNotificationEventPublisher.class);
        });
    }

    @Test
    void severitySettingsAreReadFromProperties() {
        runner.withPropertyValues("tsk.auth.notifications.default-email-level=LOW",
                "tsk.auth.notifications.include-level-zero=true").run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx.getBean(EmailAlertPolicy.class).defaultThreshold()).isEqualTo(EventSeverity.LOW);
        });
    }

    @Test
    void aBadSeveritySettingFailsStartup() {
        runner.withPropertyValues("tsk.auth.notifications.default-email-level=ZERO").run(ctx ->
                assertThat(ctx).hasFailed());
        runner.withPropertyValues("tsk.auth.notifications.severity.NOT_AN_EVENT=LOW").run(ctx ->
                assertThat(ctx).hasFailed());
    }
}
