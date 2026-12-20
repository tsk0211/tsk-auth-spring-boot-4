package dev.tsk.auth.adapter.mongo.store;

import dev.tsk.auth.core.audit.AuditChange;
import dev.tsk.auth.core.port.AuditEventStore.AuditEntry;
import dev.tsk.auth.core.port.AuditEventStore.AuditQuery;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The audit trail in a real (embedded) MongoDB: the same behaviour as the JDBC table, including the new who/what-to-which fields. */
class MongoAuditEventStoreTest extends AbstractMongoStoreTest {

    private static final Instant T = Instant.parse("2026-04-01T10:00:00Z");
    private MongoAuditEventStore store;

    @BeforeEach
    void setUpStore() {
        store = new MongoAuditEventStore(mongo);
    }

    private static AuditEntry action(String id, Instant at, String actor, String action, String subjectType, String subjectId, String scope,
                                     String outcome, List<AuditChange> changes) {
        return new AuditEntry(id, at, "ACTION", "INFO", actor, null, "203.0.113.9", "Chrome", "SUCCESS".equals(outcome), Map.of("k", "v"),
                actor, "USER", action, subjectType, subjectId, scope, outcome, "req-" + id, "sess-1", changes);
    }

    private long count(AuditQuery q) {
        return store.find(q).total();
    }

    @Test
    void everyFieldSurvivesTheRoundTrip() {
        store.record(action("a1", T, "U1", "workspace.rename", "workspace", "W1", "W1", "SUCCESS",
                List.of(new AuditChange("name", "Old", "New"), new AuditChange("visibility", null, "private"))));

        AuditEntry read = store.find(new AuditQuery(null, null, null, null, 0, 10)).items().get(0);

        assertEquals("U1", read.actorId());
        assertEquals("USER", read.actorType());
        assertEquals("workspace.rename", read.action());
        assertEquals("workspace", read.subjectType());
        assertEquals("W1", read.subjectId());
        assertEquals("W1", read.scopeId());
        assertEquals("SUCCESS", read.outcome());
        assertEquals("req-a1", read.requestId());
        assertEquals("sess-1", read.sessionId());
        assertEquals(T, read.occurredAt());
        assertEquals(Map.of("k", "v"), read.metadata());
        assertEquals(List.of(new AuditChange("name", "Old", "New"), new AuditChange("visibility", null, "private")), read.changes());
    }

    @Test
    void itFiltersByActorActionSubjectScopeAndOutcome() {
        store.record(action("a1", T, "U1", "workspace.rename", "workspace", "W1", "W1", "SUCCESS", List.of()));
        store.record(action("a2", T.plusSeconds(1), "U2", "workspace.rename", "workspace", "W2", "W2", "DENIED", List.of()));
        store.record(action("a3", T.plusSeconds(2), "U1", "member.remove", "user", "U9", "P1", "SUCCESS", List.of()));

        assertEquals(2, count(new AuditQuery(null, null, "U1", null, null, null, null, null, null, null, null, 0, 50)));
        assertEquals(2, count(new AuditQuery(null, null, null, null, null, null, null, "workspace.rename", null, null, null, 0, 50)));
        assertEquals(1, count(new AuditQuery(null, null, null, null, "workspace", "W2", null, null, null, null, null, 0, 50)));
        assertEquals(1, count(new AuditQuery(null, null, null, null, null, null, "P1", null, null, null, null, 0, 50)));
        assertEquals(1, count(new AuditQuery(null, null, null, null, null, null, null, null, "DENIED", null, null, 0, 50)));
        assertEquals(1, count(new AuditQuery("ACTION", null, "U1", null, null, null, null, "member.remove", "SUCCESS", null, null, 0, 50)));
    }

    @Test
    void involvingFindsWhatAPersonDidAndWhatWasDoneToThem() {
        store.record(action("a1", T, "U9", "workspace.rename", "workspace", "W1", null, "SUCCESS", List.of()));
        store.record(action("a2", T.plusSeconds(1), "U1", "member.remove", "user", "U9", "P1", "SUCCESS", List.of()));
        store.record(new AuditEntry("a3", T.plusSeconds(2), "USER_SUSPENDED", "HIGH", "U9", "ADMIN", null, null, true, Map.of("by", "U1")));
        store.record(action("a4", T.plusSeconds(3), "U2", "workspace.rename", "workspace", "W2", null, "SUCCESS", List.of()));

        List<String> ids = store.find(new AuditQuery(null, null, null, "U9", null, null, null, null, null, null, null, 0, 50))
                .items().stream().map(AuditEntry::id).toList();

        assertEquals(List.of("a3", "a2", "a1"), ids);
    }

    @Test
    void aPeriodOfOnePersonsActivityComesBackAsAWindowNewestFirst() {
        for (int month = 0; month < 12; month++) {
            store.record(action("m" + month, T.plusSeconds(86_400L * 30 * month), "U1", "x.y", null, null, null, "SUCCESS", List.of()));
        }
        Instant from = T.plusSeconds(86_400L * 30 * 3);
        Instant to = T.plusSeconds(86_400L * 30 * 9);

        List<String> ids = store.find(new AuditQuery(null, null, "U1", null, null, null, null, null, null, from, to, 0, 50))
                .items().stream().map(AuditEntry::id).toList();

        assertEquals(List.of("m8", "m7", "m6", "m5", "m4", "m3"), ids);
    }

    @Test
    void batchWritesStoreEveryEntryAndEmptyBatchesAreIgnored() {
        List<AuditEntry> batch = new ArrayList<>();
        for (int i = 0; i < 50; i++) batch.add(action("b" + i, T.plusSeconds(i), "U1", "x.y", null, null, null, "SUCCESS", List.of()));

        store.recordAll(batch);
        store.recordAll(List.of());

        assertEquals(50, count(new AuditQuery(null, null, null, null, 0, 100)));
    }

    @Test
    void walkingWithAKeysetVisitsEveryEntryOnceNewestFirstEvenWhenTimesTie() {
        for (int i = 0; i < 25; i++) {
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

        assertEquals(25, seen.size());
        assertEquals(25, seen.stream().distinct().count());
        assertEquals("k24", seen.get(0));
        assertEquals("k00", seen.get(24));
    }

    @Test
    void entriesFromBeforeTheNewFieldsStillReadAndGetAnOutcome() {
        store.record(new AuditEntry("old1", T, "LOGIN_FAILURE", "ZERO", "U1", "local", null, null, false, Map.of()));

        AuditEntry read = store.find(new AuditQuery(null, null, null, null, 0, 10)).items().get(0);

        assertEquals("FAILED", read.outcome());
        assertTrue(read.changes().isEmpty());
    }

    @Test
    void aMonthCanBePurgedWithoutTouchingTheNeighboursAndTheOldestIsFound() {
        assertFalse(store.oldestOccurredAt().isPresent());
        store.record(action("p1", T, "U1", "x.y", null, null, null, "SUCCESS", List.of()));                                                       // 2026-04-01
        store.record(action("p2", T.plusSeconds(100), "U1", "x.y", null, null, null, "SUCCESS", List.of()));
        store.record(action("p3", Instant.parse("2026-05-01T00:00:00Z"), "U1", "x.y", null, null, null, "SUCCESS", List.of()));                   // first instant of May
        store.record(action("p0", Instant.parse("2026-03-31T23:59:59Z"), "U1", "x.y", null, null, null, "SUCCESS", List.of()));                  // last second of March
        assertEquals(Instant.parse("2026-03-31T23:59:59Z"), store.oldestOccurredAt().orElseThrow());

        long removed = store.purgeRange(Instant.parse("2026-04-01T00:00:00Z"), Instant.parse("2026-05-01T00:00:00Z"));

        assertEquals(2, removed);
        List<String> left = store.find(new AuditQuery(null, null, null, null, 0, 10)).items().stream().map(AuditEntry::id).toList();
        assertEquals(List.of("p3", "p0"), left);
    }
}
