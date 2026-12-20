package dev.tsk.auth.notifications.config;

import dev.tsk.auth.autoconfigure.AuthAutoConfiguration;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.NotificationPort;
import dev.tsk.auth.core.port.SessionStore;
import dev.tsk.auth.notifications.publisher.DbNotificationEventPublisher;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

/** With notifications switched on, the database publisher is used, not the core's do-nothing fallback. */
class NotificationsPublisherOrderTest {

    @Test
    void theDatabasePublisherWinsOverTheCoresNoOpFallback() {
        new ApplicationContextRunner()
                // the store comes from the mock below; keep the JPA store part out of this test
                .withClassLoader(new FilteredClassLoader(jakarta.persistence.EntityManager.class))
                .withConfiguration(AutoConfigurations.of(AuthAutoConfiguration.class, NotificationsAutoConfiguration.class))
                .withBean(NotificationPort.class, () -> mock(NotificationPort.class))
                .withBean(SessionStore.class, () -> mock(SessionStore.class))
                .withPropertyValues("tsk.auth.notifications.enabled=true")
                .run(ctx -> {
                    assertThat(ctx).hasNotFailed();
                    assertThat(ctx.getBean(AuthEventPublisher.class)).isInstanceOf(DbNotificationEventPublisher.class);
                });
    }
}
