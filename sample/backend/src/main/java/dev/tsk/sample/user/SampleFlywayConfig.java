package dev.tsk.sample.user;

import org.flywaydb.core.Flyway;
import org.springframework.boot.jpa.autoconfigure.EntityManagerFactoryDependsOnPostProcessor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import javax.sql.DataSource;

/**
 * Runs the application's own migrations (the {@code sample_users} table).
 *
 * <p>The JPA adapter runs its own Flyway ({@code tskAuthFlyway}, location {@code db/tsk-auth/migration}, history
 * table {@code flyway_schema_history_auth}) so it never collides with yours. Spring Boot's automatic Flyway backs off
 * when any {@code Flyway} bean exists, so <b>migrations placed in {@code db/migration} would silently never run</b>.
 * Declare your own bean with your own location and history table, and make Hibernate wait for both.
 *
 * <p><b>Order does not matter.</b> Your migration may run before or after the library's: the library baselines at
 * version 0, so it still applies its own V1 when your tables are already there. (Earlier versions baselined at 1,
 * skipped V1 and failed at V2 with {@code relation "auth_sessions" does not exist}; they needed a
 * {@code @DependsOn} on the library's {@code tskAuthFlyway} bean.)
 */
@Configuration
public class SampleFlywayConfig {

    @Bean
    Flyway sampleFlyway(DataSource dataSource) {
        Flyway flyway = Flyway.configure()
                .dataSource(dataSource)
                .locations("classpath:db/sample/migration")
                .table("flyway_schema_history_sample")
                // Your history table is new, but the schema is not empty (the library's tables are there). Flyway
                // refuses that unless you allow a baseline. Baseline at 0, NOT the default 1, or Flyway would treat
                // your V1 as already applied and skip it.
                .baselineOnMigrate(true)
                .baselineVersion("0")
                .load();
        flyway.migrate();
        return flyway;
    }

    @Bean
    static EntityManagerFactoryDependsOnPostProcessor sampleFlywayDependsOn() {
        return new EntityManagerFactoryDependsOnPostProcessor("sampleFlyway", "tskAuthFlyway");
    }
}
