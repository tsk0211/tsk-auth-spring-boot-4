package dev.tsk.auth.adapter.jpa;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.support.DefaultListableBeanFactory;
import org.springframework.boot.autoconfigure.AutoConfigurationPackages;
import org.springframework.boot.persistence.autoconfigure.EntityScanPackages;

import static org.assertj.core.api.Assertions.assertThat;

/** The adapter's entities join the JPA scan without freezing the package list other modules still add to. */
class JpaEntityScanAutoConfigurationTest {

    private final JpaEntityScanAutoConfiguration.EntityPackagesRegistrar registrar =
            new JpaEntityScanAutoConfiguration.EntityPackagesRegistrar();

    @Test
    void joinsTheApplicationsOwnEntityScan() {
        DefaultListableBeanFactory factory = new DefaultListableBeanFactory();
        EntityScanPackages.register(factory, "com.example.app");
        registrar.registerBeanDefinitions(null, factory);
        assertThat(EntityScanPackages.get(factory).getPackageNames())
                .containsExactlyInAnyOrder("dev.tsk.auth.adapter.jpa.entity", "com.example.app");
    }

    @Test
    void withoutAnEntityScanItLeavesBootScanningTheAutoConfigurationPackages() {
        DefaultListableBeanFactory factory = new DefaultListableBeanFactory();
        registrar.registerBeanDefinitions(null, factory);
        assertThat(factory.containsBeanDefinition(EntityScanPackages.class.getName())).isFalse();
    }

    @Test
    void packagesAddedAfterTheAdapterStillReachTheScan() {
        DefaultListableBeanFactory factory = new DefaultListableBeanFactory();
        AutoConfigurationPackages.register(factory, "com.example.app", "dev.tsk.auth.adapter.jpa");
        registrar.registerBeanDefinitions(null, factory);
        AutoConfigurationPackages.register(factory, "dev.tsk.auth.notifications.repository");
        assertThat(AutoConfigurationPackages.get(factory))
                .contains("com.example.app", "dev.tsk.auth.adapter.jpa", "dev.tsk.auth.notifications.repository");
    }
}
