package dev.tsk.auth.adapter.jpa;

import jakarta.persistence.EntityManager;
import org.springframework.beans.factory.support.BeanDefinitionRegistry;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.AutoConfigurationPackage;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingClass;
import org.springframework.boot.hibernate.autoconfigure.HibernateJpaAutoConfiguration;
import org.springframework.boot.persistence.autoconfigure.EntityScanPackages;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.ImportBeanDefinitionRegistrar;
import org.springframework.core.type.AnnotationMetadata;

/**
 * Registers tsk-auth JPA entity and repository packages BEFORE Hibernate builds
 * the EntityManagerFactory, so consuming apps don't need to scan these packages.
 *
 * <ul>
 *   <li>{@code @AutoConfigurationPackage} adds {@code dev.tsk.auth.adapter.jpa} to the list of
 *       auto-configuration packages. Spring Boot's JpaRepositoriesAutoConfiguration finds the repositories there,
 *       and Hibernate finds the entities there too, beside the application's own, avoiding the need for
 *       {@code @EnableJpaRepositories} inside an auto-configuration class (which causes
 *       jpaSharedEM_entityManagerFactory errors).</li>
 *   <li>When the application declares its own {@code @EntityScan}, Spring Boot scans only those packages, so
 *       {@code dev.tsk.auth.adapter.jpa.entity} is added to them.</li>
 * </ul>
 *
 * <p>Nothing here reads the auto-configuration package list while bean definitions are still being registered:
 * reading it creates its bean, which then keeps that list, and packages that other modules (auth-notifications)
 * add afterwards were lost to Spring Boot's repository scan.
 */
@AutoConfiguration(before = HibernateJpaAutoConfiguration.class)
@ConditionalOnClass(EntityManager.class)
@ConditionalOnMissingClass("org.springframework.data.mongodb.core.MongoTemplate")
@AutoConfigurationPackage(basePackages = "dev.tsk.auth.adapter.jpa")
@Import(JpaEntityScanAutoConfiguration.EntityPackagesRegistrar.class)
public class JpaEntityScanAutoConfiguration {

    /** Adds the adapter's entity package to the application's own {@code @EntityScan}, when it has one. */
    static class EntityPackagesRegistrar implements ImportBeanDefinitionRegistrar {

        @Override
        public void registerBeanDefinitions(AnnotationMetadata importingClassMetadata, BeanDefinitionRegistry registry) {
            if (registry.containsBeanDefinition(EntityScanPackages.class.getName())) {
                EntityScanPackages.register(registry, "dev.tsk.auth.adapter.jpa.entity");
            }
        }
    }
}
