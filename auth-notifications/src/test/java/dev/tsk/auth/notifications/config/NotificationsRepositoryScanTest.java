package dev.tsk.auth.notifications.config;

import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.AutoConfigurationPackages;
import org.springframework.boot.hibernate.autoconfigure.HibernateJpaAutoConfiguration;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.core.io.ClassPathResource;
import org.springframework.data.jpa.repository.config.EnableJpaRepositories;
import org.springframework.data.jpa.repository.support.JpaRepositoryFactoryBean;

import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The module must not switch Spring Boot's repository scan off. A {@code @EnableJpaRepositories} anywhere does exactly
 * that, and the JPA adapter's repositories then went missing at start-up. The module's repository package is added to
 * the auto-configuration packages instead, so Boot's one scan finds it beside the adapter's and the application's.
 * It has to be added before Hibernate's auto-configuration, or Boot's scan has already run when it arrives.
 */
class NotificationsRepositoryScanTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withUserConfiguration(NotificationsJpaScanAutoConfiguration.class);

    @Test
    void theModuleDoesNotDeclareItsOwnRepositoryScan() {
        assertThat(NotificationsJpaScanAutoConfiguration.class.isAnnotationPresent(EnableJpaRepositories.class)).isFalse();
        assertThat(NotificationsAutoConfiguration.JpaStoreConfiguration.class.isAnnotationPresent(EnableJpaRepositories.class))
                .isFalse();
    }

    @Test
    void itsRepositoryPackageJoinsBootsScanAndNoRepositoryIsRegisteredByTheModuleItself() {
        runner.run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(AutoConfigurationPackages.get(ctx.getBeanFactory())).contains("dev.tsk.auth.notifications.repository");
            assertThat(ctx.getBeanNamesForType(JpaRepositoryFactoryBean.class)).isEmpty();
        });
    }

    @Test
    void thePackagesAreRegisteredBeforeBootsJpaAutoConfigurationRuns() {
        AutoConfiguration order = NotificationsJpaScanAutoConfiguration.class.getAnnotation(AutoConfiguration.class);
        assertThat(order.before()).contains(HibernateJpaAutoConfiguration.class);
    }

    @Test
    void theScanIsAnAutoConfigurationOfItsOwn() throws Exception {
        String imports = new ClassPathResource(
                "META-INF/spring/org.springframework.boot.autoconfigure.AutoConfiguration.imports")
                .getContentAsString(StandardCharsets.UTF_8);
        assertThat(imports).contains(NotificationsJpaScanAutoConfiguration.class.getName());
    }
}
