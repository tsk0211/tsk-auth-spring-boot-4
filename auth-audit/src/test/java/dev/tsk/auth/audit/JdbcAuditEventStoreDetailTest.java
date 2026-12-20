package dev.tsk.auth.audit;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.core.audit.AuditChange;
import dev.tsk.auth.core.port.AuditEventStore.AuditEntry;
import dev.tsk.auth.core.port.AuditEventStore.AuditQuery;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/** The who/what-to-which part of the audit table: the new columns, the filters on them, batch writes, deep paging and the purge. */
class JdbcAuditEventStoreDetailTest {

    private JdbcAuditEventStore store;
    private static final Instant T = Instant.parse("2026-04-01T10:00:00Z");

    @BeforeEach
    void setUp() {
        JdbcTemplate jdbc = new JdbcTemplate(new DriverManagerDataSource("jdbc:h2:mem:audit-detail-" + UUID.randomUUID() + ";DB_CLOSE_DELAY=-1", "sa", ""));
        jdbc.execute("CREATE TABLE tsk_auth_audit_event (id VARCHAR(64) PRIMARY KEY, occurred_at TIMESTAMP WITH TIME ZONE NOT NULL, "
                + "event_type VARCHAR(60) NOT NULL, severity VARCHAR(12), user_id VARCHAR(100), provider VARCHAR(50), "
                + "ip_address VARCHAR(64), device_info VARCHAR(512), success BOOLEAN NOT NULL, metadata TEXT, "
                + "actor_id VARCHAR(100), actor_type VARCHAR(12), action VARCHAR(100), subject_type VARCHAR(60), subject_id VARCHAR(100), "
                + "scope_id VARCHAR(100), outcome VARCHAR(10), request_id VARCHAR(64), session_id VARCHAR(100), changes TEXT)");
        store = new JdbcAuditEventStore(jdbc, new ObjectMapper());
    }

    private AuditEntry action(String id, Instant at, String actor, String action, String subjectType, String subjectId, String scope,
                              String outcome, List<AuditChange> changes) {
        return new AuditEntry(id, at, "ACTION", "INFO", actor, null, "203.0.113.9", "Chrome", "SUCCESS".equals(outcome), Map.of("k", "v"),
                actor, "USER", action, subjectType, subjectId, scope, outcome, "req-" + id, "sess-1", changes);
    }

    @Test
    void whoWhatToWhichThingAndFromWhatToWhatSurviveTheRoundTrip() {
        store.record(action("a1", T, "U1", "workspace.rename", "workspace", "W1", "W1", "SUCCESS",
                List.of(new AuditChange("name", "Old", "New"), new AuditChange("visibility", null, "private"))));

        AuditEntry read = store.find(new AuditQuery(null, null, null, null, 0, 10)).items().get(0);

        assertThat(read.actorId()).isEqualTo("U1");
        assertThat(read.actorType()).isEqualTo("USER");
        assertThat(read.action()).isEqualTo("workspace.rename");
        assertThat(read.subjectType()).isEqualTo("workspace");
        assertThat(read.subjectId()).isEqualTo("W1");
        assertThat(read.scopeId()).isEqualTo("W1");
        assertThat(read.outcome()).isEqualTo("SUCCESS");
        assertThat(read.requestId()).isEqualTo("req-a1");
        assertThat(read.sessionId()).isEqualTo("sess-1");
        assertThat(read.changes()).containsExactly(new AuditChange("name", "Old", "New"), new AuditChange("visibility", null, "private"));
    }

    @Test
    void itFiltersByActorActionSubjectScopeAndOutcome() {
        store.record(action("a1", T, "U1", "workspace.rename", "workspace", "W1", "W1", "SUCCESS", List.of()));
        store.record(action("a2", T.plusSeconds(1), "U2", "workspace.rename", "workspace", "W2", "W2", "DENIED", List.of()));
        store.record(action("a3", T.plusSeconds(2), "U1", "member.remove", "user", "U9", "P1", "SUCCESS", List.of()));

        assertThat(count(new AuditQuery(null, null, "U1", null, null, null, null, null, null, null, null, 0, 50))).isEqualTo(2);
        assertThat(count(new AuditQuery(null, null, null, null, null, null, null, "workspace.rename", null, null, null, 0, 50))).isEqualTo(2);
        assertThat(count(new AuditQuery(null, null, null, null, "workspace", "W2", null, null, null, null, null, 0, 50))).isEqualTo(1);
        assertThat(count(new AuditQuery(null, null, null, null, null, null, "P1", null, null, null, null, 0, 50))).isEqualTo(1);
        assertThat(count(new AuditQuery(null, null, null, null, null, null, null, null, "DENIED", null, null, 0, 50))).isEqualTo(1);
        assertThat(count(new AuditQuery("ACTION", null, "U1", null, null, null, null, "member.remove", "SUCCESS", null, null, 0, 50))).isEqualTo(1);
    }

    @Test
    void involvingFindsWhatAPersonDidAndWhatWasDoneToThem() {
        // U9 acted (a1); U9 was acted on as the subject (a2) and as the account (a3); a4 is about someone else
        store.record(action("a1", T, "U9", "workspace.rename", "workspace", "W1", null, "SUCCESS", List.of()));
        store.record(action("a2", T.plusSeconds(1), "U1", "member.remove", "user", "U9", "P1", "SUCCESS", List.of()));
        store.record(new AuditEntry("a3", T.plusSeconds(2), "USER_SUSPENDED", "HIGH", "U9", "ADMIN", null, null, true, Map.of("by", "U1")));
        store.record(action("a4", T.plusSeconds(3), "U2", "workspace.rename", "workspace", "W2", null, "SUCCESS", List.of()));

        AuditQuery q = new AuditQuery(null, null, null, "U9", null, null, null, null, null, null, null, 0, 50);

        assertThat(store.find(q).items()).extracting(AuditEntry::id).containsExactly("a3", "a2", "a1");
    }

    @Test
    void sixMonthsOfOnePersonsActivityComesBackAsAWindow() {
        for (int month = 0; month < 12; month++) {
            store.record(action("m" + month, T.plusSeconds(86_400L * 30 * month), "U1", "workspace.rename", "workspace", "W1", null, "SUCCESS", List.of()));
        }
        Instant from = T.plusSeconds(86_400L * 30 * 3);
        Instant to = T.plusSeconds(86_400L * 30 * 9);

        var page = store.find(new AuditQuery(null, null, "U1", null, null, null, null, null, null, from, to, 0, 50));

        assertThat(page.items()).extracting(AuditEntry::id).containsExactly("m8", "m7", "m6", "m5", "m4", "m3");
    }

    @Test
    void batchWritesStoreEveryEntryAndEmptyBatchesAreIgnored() {
        List<AuditEntry> batch = new ArrayList<>();
        for (int i = 0; i < 50; i++) batch.add(action("b" + i, T.plusSeconds(i), "U1", "x.y", null, null, null, "SUCCESS", List.of()));

        store.recordAll(batch);
        store.recordAll(List.of());

        assertThat(count(new AuditQuery(null, null, null, null, 0, 100))).isEqualTo(50);
    }

    @Test
    void walkingWithAKeysetVisitsEveryEntryOnceNewestFirstEvenWhenTimesTie() {
        for (int i = 0; i < 25; i++) {
            // five entries share each second, so the id has to break the ties
            store.record(action(String.format("k%02d", i), T.plusSeconds(i / 5), "U1", "x.y", null, null, null, "SUCCESS", List.of()));
        }
        AuditQuery q = new AuditQuery(null, null, "U1", null, null, null, null, null, null, null, null, 0, 1);

        List<String> seen = new ArrayList<>();
        Instant t = null;
        String id = null;
        while (true) {
            List<AuditEntry> chunk = store.findAfter(q, t, id, 7);
            if (chunk.isEmpty()) break;
            chunk.forEach(e -> seen.add(e.id()));
            t = chunk.get(chunk.size() - 1).occurredAt();
            id = chunk.get(chunk.size() - 1).id();
        }

        assertThat(seen).hasSize(25).doesNotHaveDuplicates();
        assertThat(seen.get(0)).isEqualTo("k24");
        assertThat(seen.get(24)).isEqualTo("k00");
    }

    @Test
    void entriesFromBeforeTheNewColumnsStillReadAndGetAnOutcome() {
        store.record(new AuditEntry("old1", T, "LOGIN_FAILURE", "ZERO", "U1", "local", null, null, false, Map.of()));

        AuditEntry read = store.find(new AuditQuery(null, null, null, null, 0, 10)).items().get(0);

        assertThat(read.outcome()).isEqualTo("FAILED");
        assertThat(read.changes()).isEmpty();
        assertThat(read.actorId()).isNull();
    }

    @Test
    void aMonthCanBePurgedWithoutTouchingTheNeighbours() {
        store.record(action("p1", T, "U1", "x.y", null, null, null, "SUCCESS", List.of()));                                  // 2026-04-01
        store.record(action("p2", T.plusSeconds(100), "U1", "x.y", null, null, null, "SUCCESS", List.of()));
        store.record(action("p3", Instant.parse("2026-05-01T00:00:00Z"), "U1", "x.y", null, null, null, "SUCCESS", List.of()));   // first instant of May
        store.record(action("p0", Instant.parse("2026-03-31T23:59:59Z"), "U1", "x.y", null, null, null, "SUCCESS", List.of()));  // last second of March

        long removed = store.purgeRange(Instant.parse("2026-04-01T00:00:00Z"), Instant.parse("2026-05-01T00:00:00Z"));

        assertThat(removed).isEqualTo(2);
        assertThat(store.find(new AuditQuery(null, null, null, null, 0, 10)).items()).extracting(AuditEntry::id).containsExactly("p3", "p0");
    }

    @Test
    void theOldestEntryIsFoundAndAnEmptyTableHasNone() {
        assertThat(store.oldestOccurredAt()).isEmpty();
        store.record(action("o1", T.plusSeconds(500), "U1", "x.y", null, null, null, "SUCCESS", List.of()));
        store.record(action("o2", T, "U1", "x.y", null, null, null, "SUCCESS", List.of()));

        assertThat(store.oldestOccurredAt()).contains(T);
    }

    private long count(AuditQuery q) {
        return store.find(q).total();
    }
}
