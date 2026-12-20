package dev.tsk.auth.adapter.jpa.store;

import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.persistence.autoconfigure.EntityScan;
import org.springframework.data.jpa.repository.config.EnableJpaRepositories;

/**
 * The one Spring configuration the repository-backed JPA store tests share. This module is a library with no
 * @SpringBootApplication, so the slice test needs a configuration class; keeping exactly one (and naming it
 * explicitly in AbstractJpaStoreTest) avoids "found multiple @SpringBootConfiguration classes".
 */
@SpringBootConfiguration
@EntityScan("dev.tsk.auth.adapter.jpa.entity")
@EnableJpaRepositories("dev.tsk.auth.adapter.jpa.repository")
class JpaStoreTestConfig {
}
