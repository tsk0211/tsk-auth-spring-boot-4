package dev.tsk.auth.notifications.config;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.support.DefaultListableBeanFactory;
import org.springframework.boot.autoconfigure.AutoConfigurationPackages;
import org.springframework.boot.persistence.autoconfigure.EntityScanPackages;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

/** The notifications entity joins the JPA scan without pushing the application's own entities out of it. */
class NotificationsEntityScanTest {

    private static DefaultListableBeanFactory run(String... appEntityScan) {
        DefaultListableBeanFactory factory = new DefaultListableBeanFactory();
        if (appEntityScan.length > 0) EntityScanPackages.register(factory, appEntityScan);
        new NotificationsJpaScanAutoConfiguration.EntityPackagesRegistrar().registerBeanDefinitions(null, factory);
        return factory;
    }

    @Test
    void joinsTheApplicationsOwnEntityScan() {
        assertThat(EntityScanPackages.get(run("com.example.app")).getPackageNames())
                .containsExactlyInAnyOrder("dev.tsk.auth.notifications.entity", "com.example.app");
    }

    @Test
    void withoutAnEntityScanItLeavesBootScanningTheAutoConfigurationPackages() {
        DefaultListableBeanFactory factory = run();
        assertThat(factory.containsBeanDefinition(EntityScanPackages.class.getName())).isFalse();
    }

    @Test
    void theEntityPackageIsAnAutoConfigurationPackage() {
        new ApplicationContextRunner().withUserConfiguration(NotificationsJpaScanAutoConfiguration.class)
                .run(ctx -> assertThat(AutoConfigurationPackages.get(ctx.getBeanFactory()))
                        .contains("dev.tsk.auth.notifications.entity", "dev.tsk.auth.notifications.repository"));
    }

    /** Reading the package list while registering creates its bean, and packages added later were then lost. */
    @Test
    void packagesAddedAfterThisModuleStillReachTheScan() {
        DefaultListableBeanFactory factory = new DefaultListableBeanFactory();
        AutoConfigurationPackages.register(factory, "com.example.app");
        new NotificationsJpaScanAutoConfiguration.EntityPackagesRegistrar().registerBeanDefinitions(null, factory);
        AutoConfigurationPackages.register(factory, "com.example.later");
        assertThat(AutoConfigurationPackages.get(factory)).contains("com.example.app", "com.example.later");
    }
}
