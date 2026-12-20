package dev.tsk.auth.adapter.jpa.store;

import dev.tsk.auth.adapter.jpa.repository.JpaEmailOutboxRepository;
import dev.tsk.email.outbox.EmailOutboxStore;
import dev.tsk.email.outbox.testing.EmailOutboxStoreContract;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.jdbc.test.autoconfigure.AutoConfigureTestDatabase;
import org.springframework.boot.data.jpa.test.autoconfigure.DataJpaTest;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/** The outbox contract on PostgreSQL with the real V20 migration. Skipped without {@code TSK_TEST_POSTGRES_URL}. */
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
        "spring.jpa.hibernate.ddl-auto=validate"
})
@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
@ContextConfiguration(classes = {JpaStoreTestConfig.class, PostgresMigrationsTest.CleanFirst.class, JpaEmailOutboxStoreTest.Store.class})
@Transactional(propagation = Propagation.NOT_SUPPORTED)
class JpaEmailOutboxStorePostgresTest extends EmailOutboxStoreContract {

    @DynamicPropertySource
    static void postgres(DynamicPropertyRegistry r) {
        r.add("spring.datasource.url", () -> PostgresMigrationsTest.URL);
        r.add("spring.datasource.username", () -> env("TSK_TEST_POSTGRES_USER", "postgres"));
        r.add("spring.datasource.password", () -> env("TSK_TEST_POSTGRES_PASSWORD", ""));
    }

    private static String env(String name, String fallback) {
        String v = System.getenv(name);
        return v == null ? fallback : v;
    }

    @Autowired JpaEmailOutboxRepository repo;
    @Autowired JpaEmailOutboxStore jpaStore;

    @Override
    protected EmailOutboxStore newStore() {
        repo.deleteAllInBatch();
        return jpaStore;
    }
}
