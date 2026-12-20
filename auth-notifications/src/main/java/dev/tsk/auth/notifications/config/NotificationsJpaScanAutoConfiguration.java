package dev.tsk.auth.notifications.config;

import jakarta.persistence.EntityManager;
import org.springframework.beans.factory.support.BeanDefinitionRegistry;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.AutoConfigurationPackage;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingClass;
import org.springframework.boot.persistence.autoconfigure.EntityScanPackages;
import org.springframework.boot.hibernate.autoconfigure.HibernateJpaAutoConfiguration;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.ImportBeanDefinitionRegistrar;
import org.springframework.core.type.AnnotationMetadata;

/**
 * Adds this module's repository and entity packages to Spring Boot's JPA scans, the same way auth-adapter-jpa's
 * {@code JpaEntityScanAutoConfiguration} adds its own: as auto-configuration packages, which Spring Boot's repository
 * scan and Hibernate's entity scan both read, and to the application's own {@code @EntityScan} when it has one.
 *
 * <p>Not {@code @EnableJpaRepositories}: any {@code @EnableJpaRepositories} switches Spring Boot's own repository scan
 * off, which hid the JPA adapter's and the application's repositories.
 *
 * <p>Nothing here reads the auto-configuration package list while bean definitions are still being registered:
 * reading it creates its bean, which then keeps that list, and a real application failed with "No qualifying bean of
 * type JpaNotificationRepository".
 */
@AutoConfiguration(before = HibernateJpaAutoConfiguration.class)
@ConditionalOnClass(EntityManager.class)
@ConditionalOnMissingClass("org.springframework.data.mongodb.core.MongoTemplate")
@AutoConfigurationPackage(basePackages = {"dev.tsk.auth.notifications.repository", "dev.tsk.auth.notifications.entity"})
@Import(NotificationsJpaScanAutoConfiguration.EntityPackagesRegistrar.class)
public class NotificationsJpaScanAutoConfiguration {

    /** Adds this module's entity package to the application's own {@code @EntityScan}, when it has one. */
    static class EntityPackagesRegistrar implements ImportBeanDefinitionRegistrar {

        @Override
        public void registerBeanDefinitions(AnnotationMetadata metadata, BeanDefinitionRegistry registry) {
            if (registry.containsBeanDefinition(EntityScanPackages.class.getName())) {
                EntityScanPackages.register(registry, "dev.tsk.auth.notifications.entity");
            }
        }
    }
}
