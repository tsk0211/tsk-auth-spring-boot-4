package dev.tsk.auth.adapter.mongo;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.AutoConfigurationPackage;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.data.mongodb.autoconfigure.DataMongoAutoConfiguration;
import org.springframework.boot.data.mongodb.autoconfigure.DataMongoRepositoriesAutoConfiguration;
import org.springframework.data.mongodb.core.MongoTemplate;

/**
 * Registers the adapter's repository and document package BEFORE Spring Boot's Mongo repository
 * auto-configuration scans, so consuming apps don't need to scan it — and, crucially, without hiding
 * the app's own repositories.
 *
 * Why not {@code @EnableMongoRepositories} (what this module used to do): that annotation registers a
 * repository factory bean, which makes Spring Boot's {@code DataMongoRepositoriesAutoConfiguration} back
 * off ({@code @ConditionalOnMissingBean(MongoRepositoryFactoryBean)}), so every {@code MongoRepository}
 * in the application's own package silently stopped being registered. Adding the package through
 * {@code @AutoConfigurationPackage} instead lets Boot's single scan pick up the app's repositories
 * and ours — the same approach {@code JpaEntityScanAutoConfiguration} takes for JPA.
 */
@AutoConfiguration(before = {DataMongoAutoConfiguration.class, DataMongoRepositoriesAutoConfiguration.class})
@ConditionalOnClass(MongoTemplate.class)
@AutoConfigurationPackage(basePackages = "dev.tsk.auth.adapter.mongo")
public class MongoScanAutoConfiguration {
}
