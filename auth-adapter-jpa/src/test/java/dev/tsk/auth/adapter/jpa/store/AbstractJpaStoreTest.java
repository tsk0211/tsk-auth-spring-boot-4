package dev.tsk.auth.adapter.jpa.store;

import jakarta.persistence.EntityManager;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.jpa.test.autoconfigure.DataJpaTest;
import org.springframework.test.context.ContextConfiguration;

/**
 * Shared setup for the repository-backed JPA store tests: an in-memory H2 with the schema generated from
 * the real entities (Flyway is off — the migrations are covered by the H2-safe copies the RBAC tests run).
 * Each test runs in a rolled-back transaction.
 */
@DataJpaTest(properties = "spring.flyway.enabled=false")
@ContextConfiguration(classes = JpaStoreTestConfig.class)
abstract class AbstractJpaStoreTest {

    @Autowired protected EntityManager em;

    /**
     * Pushes pending changes and empties the persistence-context cache so the next read hits the
     * database. Needed after the stores' bulk/targeted UPDATE queries, which bypass the cache.
     */
    protected void sync() {
        em.flush();
        em.clear();
    }

    /**
     * Asserts the action violates a database uniqueness/integrity constraint. A direct {@code em.flush()}
     * surfaces Hibernate's own ConstraintViolationException, while a save through a Spring Data repository
     * surfaces Spring's DataIntegrityViolationException — both mean "the database refused it".
     */
    protected static void assertConstraintViolation(org.junit.jupiter.api.function.Executable action) {
        Throwable thrown = org.junit.jupiter.api.Assertions.assertThrows(RuntimeException.class, action);
        for (Throwable t = thrown; t != null; t = t.getCause()) {
            if (t instanceof org.springframework.dao.DataIntegrityViolationException
                    || t instanceof org.hibernate.exception.ConstraintViolationException) return;
        }
        org.junit.jupiter.api.Assertions.fail("expected a constraint violation but got: " + thrown);
    }
}
