package dev.tsk.auth.adapter.jpa.store;

import jakarta.persistence.EntityManager;
import jakarta.persistence.EntityManagerFactory;
import jakarta.persistence.Persistence;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Map;
import java.util.UUID;

/**
 * Shared bootstrap for RBAC JPA store tests: runs the real Flyway migration (single consolidated
 * V1, fresh-database baseline) against a fresh in-memory H2 database before each test, then hands
 * back a plain {@link EntityManager} — no Spring context involved, matching how these stores
 * behave in any consuming app regardless of framework wiring.
 *
 * A brand-new randomly-named H2 database is used per test method so tests never see leftover
 * state from one another, even though H2's DB_CLOSE_DELAY=-1 keeps each instance alive for the
 * lifetime of the JVM.
 */
abstract class RbacJpaTestSupport {

    private static final Logger log = LoggerFactory.getLogger(RbacJpaTestSupport.class);

    protected EntityManagerFactory emf;
    protected EntityManager em;

    @BeforeEach
    void migrateAndOpenEntityManager() {
        // The real migrations, in H2's own mode, with the placeholder values the adapter's Flyway picks for H2.
        String jdbcUrl = "jdbc:h2:mem:tskauth_rbac_" + UUID.randomUUID() + ";DB_CLOSE_DELAY=-1";
        log.info("[tsk-auth-test] RbacJpaTestSupport: running Flyway migrations against fresh H2 instance {}", jdbcUrl);

        Flyway flyway = Flyway.configure()
                .dataSource(jdbcUrl, "sa", "")
                .locations("classpath:db/tsk-auth/migration")
                .placeholders(dev.tsk.auth.adapter.jpa.schema.TskVendorSqlSchemaPlaceholders.H2_VALUES)
                .table("flyway_schema_history_auth_test")
                .load();
        flyway.migrate();
        log.info("[tsk-auth-test] RbacJpaTestSupport: migration applied (users/credentials + RBAC/ReBAC/ABAC tables)");

        emf = Persistence.createEntityManagerFactory("tsk-auth-test", Map.of(
                "jakarta.persistence.jdbc.url", jdbcUrl
        ));
        em = emf.createEntityManager();
    }

    @AfterEach
    void closeEntityManager() {
        if (em != null) em.close();
        if (emf != null) emf.close();
    }

    /** Every store method assumes an ambient Spring-managed transaction; here we manage it explicitly. */
    protected void inTransaction(Runnable action) {
        em.getTransaction().begin();
        try {
            action.run();
            em.getTransaction().commit();
        } catch (RuntimeException e) {
            em.getTransaction().rollback();
            throw e;
        }
    }
}
