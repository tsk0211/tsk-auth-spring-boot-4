package dev.tsk.auth.subscription.support;

import org.springframework.core.io.ByteArrayResource;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.jdbc.datasource.init.ResourceDatabasePopulator;
import org.springframework.transaction.support.TransactionTemplate;

import javax.sql.DataSource;
import java.nio.charset.StandardCharsets;
import java.util.UUID;

/** A fresh in-memory database with this module's migrations (V22, V24) applied, for the JDBC store tests. */
public final class SubscriptionDb {

    public final DataSource dataSource;
    public final JdbcTemplate jdbc;
    public final TransactionTemplate tx;

    public SubscriptionDb() {
        dataSource = new DriverManagerDataSource(
                "jdbc:h2:mem:subscription-" + UUID.randomUUID() + ";DB_CLOSE_DELAY=-1", "sa", "");
        // The migrations' placeholders, with the values the JPA adapter's Flyway uses for H2.
        String sql = (read("db/tsk-auth/migration/V22__subscription_store.sql") + "\n"
                + read("db/tsk-auth/migration/V24__subscription_lifecycle.sql"))
                .replace("${tsk_timestamp}", "TIMESTAMP WITH TIME ZONE")
                .replace("${tsk_text}", "CHARACTER LARGE OBJECT")
                .replace("${tsk_now}", "CURRENT_TIMESTAMP");
        new ResourceDatabasePopulator(new ByteArrayResource(sql.getBytes(StandardCharsets.UTF_8))).execute(dataSource);
        jdbc = new JdbcTemplate(dataSource);
        tx = new TransactionTemplate(new DataSourceTransactionManager(dataSource));
    }

    private static String read(String path) {
        try (var in = new ClassPathResource(path).getInputStream()) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (java.io.IOException e) {
            throw new IllegalStateException(e);
        }
    }
}
