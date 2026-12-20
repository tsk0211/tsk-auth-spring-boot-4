package dev.tsk.auth.adapter.jpa.store;

import dev.tsk.auth.adapter.jpa.repository.JpaAuthSessionRepository;
import dev.tsk.auth.adapter.jpa.repository.JpaUserCredentialRepository;
import dev.tsk.auth.core.model.AuthSessionModel;
import dev.tsk.auth.core.model.UserCredential;
import jakarta.persistence.EntityManager;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ConditionEvaluationResult;
import org.junit.jupiter.api.extension.ExecutionCondition;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.extension.ExtensionContext;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.jdbc.test.autoconfigure.AutoConfigureTestDatabase;
import org.springframework.boot.data.jpa.test.autoconfigure.DataJpaTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.time.Duration;
import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Runs the real Flyway migrations on PostgreSQL, then has Hibernate validate every entity against the result, so a
 * migration that does not match its entity fails here rather than in an app at startup. The other JPA tests use H2
 * with a generated schema and never run the migrations.
 *
 * <p>Needs {@code TSK_TEST_POSTGRES_URL} (for example {@code jdbc:postgresql://localhost:5432/tsk_test}, the database
 * name must contain "test" because the schema is dropped first), plus {@code TSK_TEST_POSTGRES_USER} and
 * {@code TSK_TEST_POSTGRES_PASSWORD}. CI sets them; without them the test is skipped on a developer machine.
 */
@ExtendWith(PostgresMigrationsTest.PostgresConfigured.class)
@DataJpaTest(properties = {
        "spring.flyway.enabled=true",
        "spring.flyway.locations=classpath:db/tsk-auth/migration",
        // The values the adapter's TskVendorSqlSchemaPlaceholders picks for PostgreSQL.
        "spring.flyway.placeholders.tsk_timestamp=TIMESTAMP WITH TIME ZONE",
        "spring.flyway.placeholders.tsk_text=TEXT",
        "spring.flyway.placeholders.tsk_now=CURRENT_TIMESTAMP",
        "spring.flyway.placeholders.tsk_lower_open=LOWER(",
        "spring.flyway.placeholders.tsk_lower_close=)",
        "spring.flyway.clean-disabled=false",
        "spring.flyway.clean-on-validation-error=false",
        "spring.jpa.hibernate.ddl-auto=validate"
})
@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
@ContextConfiguration(classes = {JpaStoreTestConfig.class, PostgresMigrationsTest.CleanFirst.class})
class PostgresMigrationsTest {

    static final String URL = System.getenv("TSK_TEST_POSTGRES_URL");

    /** Skips without a URL; refuses a database whose name does not say it is for tests. */
    static class PostgresConfigured implements ExecutionCondition {
        @Override
        public ConditionEvaluationResult evaluateExecutionCondition(ExtensionContext context) {
            if (URL == null || URL.isBlank()) {
                return ConditionEvaluationResult.disabled("TSK_TEST_POSTGRES_URL is not set");
            }
            String db = URL.replaceFirst("\\?.*$", "").replaceFirst("^.*/", "");
            if (!db.toLowerCase().contains("test")) {
                throw new IllegalStateException("TSK_TEST_POSTGRES_URL must name a database whose name contains \"test\": "
                        + "this test drops its schema first.");
            }
            return ConditionEvaluationResult.enabled("PostgreSQL at TSK_TEST_POSTGRES_URL");
        }
    }

    /** Starts from an empty schema every run, so every migration runs from V1. */
    @org.springframework.boot.test.context.TestConfiguration
    static class CleanFirst {
        @org.springframework.context.annotation.Bean
        org.springframework.boot.flyway.autoconfigure.FlywayMigrationStrategy cleanThenMigrate() {
            return flyway -> { flyway.clean(); flyway.migrate(); };
        }
    }

    @DynamicPropertySource
    static void postgres(DynamicPropertyRegistry r) {
        r.add("spring.datasource.url", () -> URL);
        r.add("spring.datasource.username", () -> env("TSK_TEST_POSTGRES_USER", "postgres"));
        r.add("spring.datasource.password", () -> env("TSK_TEST_POSTGRES_PASSWORD", ""));
    }

    private static String env(String name, String fallback) {
        String v = System.getenv(name);
        return v == null ? fallback : v;
    }

    @Autowired JdbcTemplate jdbc;
    @Autowired EntityManager em;
    @Autowired JpaAuthSessionRepository sessionRepo;
    @Autowired JpaUserCredentialRepository credentialRepo;

    @Test
    void everyMigrationRunsAndMatchesTheEntities() {
        // reaching here means Flyway ran V1..latest and Hibernate's validate found no mismatch
        Integer failed = jdbc.queryForObject(
                "SELECT COUNT(*) FROM flyway_schema_history WHERE success = false", Integer.class);
        assertEquals(0, failed);
        Integer latest = jdbc.queryForObject(
                "SELECT MAX(CAST(version AS INTEGER)) FROM flyway_schema_history WHERE version IS NOT NULL", Integer.class);
        assertTrue(latest >= 21, "expected at least V21, got V" + latest);
    }

    @Test
    void theRefreshVersionAndItsGraceQueryWorkOnPostgres() {
        JpaSessionStore sessions = new JpaSessionStore(sessionRepo);
        AuthSessionModel s = new AuthSessionModel();
        s.setId("pg-s1");
        s.setUserId("u1");
        s.setExpiresAt(Instant.now().plus(Duration.ofHours(1)));
        sessions.save(s);
        em.flush();
        Instant before = Instant.now().minusSeconds(1);

        assertTrue(sessions.advanceRefreshVersion("pg-s1", 0));
        assertFalse(sessions.advanceRefreshVersion("pg-s1", 0));
        assertTrue(sessions.wasRefreshVersionAdvancedSince("pg-s1", 0, before));
        assertFalse(sessions.wasRefreshVersionAdvancedSince("pg-s1", 0, Instant.now().plusSeconds(1)));
    }

    @Test
    void aResetTokenIsConsumedOnceOnPostgres() {
        JpaCredentialStore credentials = new JpaCredentialStore(credentialRepo);
        UserCredential c = new UserCredential("pg-u1");
        c.setResetTokenHash("pg-hash");
        c.setResetTokenExpiresAt(Instant.now().plus(Duration.ofMinutes(15)));
        credentials.save(c);
        em.flush();

        assertTrue(credentials.consumeResetToken("pg-hash", Instant.now()));
        assertFalse(credentials.consumeResetToken("pg-hash", Instant.now()));
    }
}
