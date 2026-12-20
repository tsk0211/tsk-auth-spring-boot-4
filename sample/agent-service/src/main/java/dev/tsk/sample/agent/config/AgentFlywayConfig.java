package dev.tsk.sample.agent.config;

import org.flywaydb.core.Flyway;
import org.springframework.boot.jpa.autoconfigure.EntityManagerFactoryDependsOnPostProcessor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import javax.sql.DataSource;

/**
 * Runs this service's own schema migrations, next to the library's.
 *
 * <p><b>Why a bean instead of Spring Boot's automatic Flyway:</b> {@code auth-adapter-jpa} defines its own
 * {@code Flyway} bean for the auth tables ({@code tskAuthFlyway}, history table {@code flyway_schema_history_auth}).
 * Spring Boot's Flyway auto-configuration backs off when any {@code Flyway} bean exists, so migrations placed in
 * {@code db/migration} would never run. Define your own bean with your own location and your own history table,
 * and make Hibernate wait for both (the {@code EntityManagerFactoryDependsOnPostProcessor} below).
 *
 * <p>Order does not matter: the library baselines at version 0, so it applies its own V1 even if your tables already
 * exist. (Earlier versions baselined at 1 and needed a {@code @DependsOn} on the library's {@code tskAuthFlyway} bean.)
 */
@Configuration
public class AgentFlywayConfig {

    @Bean
    Flyway agentFlyway(DataSource dataSource) {
        Flyway flyway = Flyway.configure()
                .dataSource(dataSource)
                .locations("classpath:db/agents/migration")
                .table("flyway_schema_history_agents")
                // The schema is not empty (the library's tables are there) and this history table is new. Baseline at
                // 0, NOT the default 1, or Flyway would treat your V1 as already applied and skip it.
                .baselineOnMigrate(true)
                .baselineVersion("0")
                .load();
        flyway.migrate();
        return flyway;
    }

    @Bean
    static EntityManagerFactoryDependsOnPostProcessor agentFlywayDependsOn() {
        return new EntityManagerFactoryDependsOnPostProcessor("agentFlyway", "tskAuthFlyway");
    }
}
