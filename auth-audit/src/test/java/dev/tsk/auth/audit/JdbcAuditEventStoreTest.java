package dev.tsk.auth.audit;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.core.model.PageResult;
import dev.tsk.auth.core.port.AuditEventStore.AuditEntry;
import dev.tsk.auth.core.port.AuditEventStore.AuditQuery;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/** The audit table, against a real (in-memory) database: append, read back newest first, filter, page. */
class JdbcAuditEventStoreTest {

    private JdbcAuditEventStore store;

    @BeforeEach
    void setUp() {
        DriverManagerDataSource ds = new DriverManagerDataSource("jdbc:h2:mem:audit-" + UUID.randomUUID() + ";DB_CLOSE_DELAY=-1", "sa", "");
        JdbcTemplate jdbc = new JdbcTemplate(ds);
        // the same columns as migrations V17 and V18 (H2 spells the timestamp type differently from PostgreSQL)
        jdbc.execute("CREATE TABLE tsk_auth_audit_event (id VARCHAR(64) PRIMARY KEY, occurred_at TIMESTAMP WITH TIME ZONE NOT NULL, "
                + "event_type VARCHAR(60) NOT NULL, severity VARCHAR(12), user_id VARCHAR(100), provider VARCHAR(50), "
                + "ip_address VARCHAR(64), device_info VARCHAR(512), success BOOLEAN NOT NULL, metadata TEXT, "
                + "actor_id VARCHAR(100), actor_type VARCHAR(12), action VARCHAR(100), subject_type VARCHAR(60), subject_id VARCHAR(100), "
                + "scope_id VARCHAR(100), outcome VARCHAR(10), request_id VARCHAR(64), session_id VARCHAR(100), changes TEXT)");
        store = new JdbcAuditEventStore(jdbc, new ObjectMapper());
    }

    private void add(String type, String user, Instant at, boolean success, Map<String, String> meta) {
        store.record(new AuditEntry(UUID.randomUUID().toString(), at, type, "LOW", user, "local", "203.0.113.9", "Chrome", success, meta));
    }

    @Test
    void entriesComeBackNewestFirstWithEveryFieldIntact() {
        Instant t = Instant.parse("2026-10-07T10:00:00Z");
        add("ROLE_ASSIGNED", "U1", t, true, Map.of("role", "ADMIN", "by", "U9"));
        add("USER_DELETED", "U2", t.plusSeconds(60), false, Map.of());

        PageResult<AuditEntry> all = store.find(new AuditQuery(null, null, null, null, 0, 10));

        assertThat(all.total()).isEqualTo(2);
        assertThat(all.items()).extracting(AuditEntry::type).containsExactly("USER_DELETED", "ROLE_ASSIGNED");
        AuditEntry assigned = all.items().get(1);
        assertThat(assigned.userId()).isEqualTo("U1");
        assertThat(assigned.occurredAt()).isEqualTo(t);
        assertThat(assigned.success()).isTrue();
        assertThat(assigned.metadata()).containsEntry("role", "ADMIN").containsEntry("by", "U9");
        assertThat(all.items().get(0).success()).isFalse();
    }

    @Test
    void itFiltersByTypeUserAndTimeAndPages() {
        Instant t = Instant.parse("2026-10-07T10:00:00Z");
        for (int i = 0; i < 5; i++) add("LOGIN_FAILURE", "U1", t.plusSeconds(i), false, Map.of());
        add("LOGIN_SUCCESS", "U1", t.plusSeconds(10), true, Map.of());
        add("LOGIN_FAILURE", "U2", t.plusSeconds(11), false, Map.of());

        assertThat(store.find(new AuditQuery("LOGIN_FAILURE", null, null, null, 0, 50)).total()).isEqualTo(6);
        assertThat(store.find(new AuditQuery("LOGIN_FAILURE", "U1", null, null, 0, 50)).total()).isEqualTo(5);
        assertThat(store.find(new AuditQuery(null, "U2", null, null, 0, 50)).total()).isEqualTo(1);
        assertThat(store.find(new AuditQuery(null, null, t.plusSeconds(3), t.plusSeconds(10), 0, 50)).total()).isEqualTo(2);   // t+3 and t+4: from is inclusive, to is exclusive

        PageResult<AuditEntry> second = store.find(new AuditQuery("LOGIN_FAILURE", "U1", null, null, 1, 2));
        assertThat(second.items()).hasSize(2);
        assertThat(second.total()).isEqualTo(5);
        assertThat(second.totalPages()).isEqualTo(3);
    }

    @Test
    void overlongValuesAreCutToTheColumnsInsteadOfFailingTheWrite() {
        store.record(new AuditEntry(UUID.randomUUID().toString(), Instant.now(), "LOGIN_FAILURE", "ZERO", "U".repeat(500),
                "p".repeat(500), "1".repeat(500), "d".repeat(5000), false, Map.of()));

        AuditEntry read = store.find(new AuditQuery(null, null, null, null, 0, 1)).items().get(0);
        assertThat(read.userId()).hasSize(100);
        assertThat(read.deviceInfo()).hasSize(512);
    }
}
