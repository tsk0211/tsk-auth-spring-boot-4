package dev.tsk.auth.audit;

import dev.tsk.auth.core.audit.AuditCaller;
import dev.tsk.auth.core.audit.AuditChange;
import dev.tsk.auth.core.model.PageResult;
import dev.tsk.auth.core.port.AuditEventStore;
import dev.tsk.auth.core.port.AuditEventStore.AuditEntry;
import dev.tsk.auth.core.port.AuditEventStore.AuditQuery;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/** What an application records with {@code AuditTrail}: who (filled in), what, to which thing, in which scope, from what to what. */
class QueuedAuditTrailTest {

    private final List<AuditEntry> written = Collections.synchronizedList(new ArrayList<>());
    private AsyncAuditWriter writer;
    private QueuedAuditTrail trail;

    @BeforeEach
    void setUp() {
        AuditEventStore store = new AuditEventStore() {
            @Override public void record(AuditEntry e) { written.add(e); }
            @Override public PageResult<AuditEntry> find(AuditQuery q) { return new PageResult<>(written, 0, 50, written.size()); }
            @Override public List<AuditEntry> findAfter(AuditQuery q, Instant t, String id, int limit) { return List.of(); }
        };
        writer = new AsyncAuditWriter(() -> store, false, false, 10, 10, 5, 0);
        trail = new QueuedAuditTrail(writer, () -> new AuditCaller("U1", "USER", "203.0.113.9", "Chrome", "req-12345678", "sess-1"));
    }

    @AfterEach
    void tearDown() {
        RequestContextHolder.resetRequestAttributes();
        writer.destroy();
    }

    @Test
    void anEntryCarriesTheCallerTheSubjectTheScopeAndEveryChange() {
        trail.record("workspace.rename").subject("workspace", "W1").scope("W1")
                .change("name", "Old", "New").change("visibility", null, "private").meta("reason", "rebrand").commit();

        assertThat(written).hasSize(1);
        AuditEntry e = written.get(0);
        assertThat(e.type()).isEqualTo(AuditEventStore.ACTION_TYPE);
        assertThat(e.action()).isEqualTo("workspace.rename");
        assertThat(e.actorId()).isEqualTo("U1");
        assertThat(e.actorType()).isEqualTo("USER");
        assertThat(e.subjectType()).isEqualTo("workspace");
        assertThat(e.subjectId()).isEqualTo("W1");
        assertThat(e.scopeId()).isEqualTo("W1");
        assertThat(e.outcome()).isEqualTo("SUCCESS");
        assertThat(e.ipAddress()).isEqualTo("203.0.113.9");
        assertThat(e.requestId()).isEqualTo("req-12345678");
        assertThat(e.sessionId()).isEqualTo("sess-1");
        assertThat(e.id()).isNotBlank();
        assertThat(e.metadata()).containsEntry("reason", "rebrand");
        assertThat(e.changes()).containsExactly(new AuditChange("name", "Old", "New"), new AuditChange("visibility", null, "private"));
    }

    @Test
    void theTimeIsWhenTheActionWasStartedNotWhenTheWriterGotToIt() throws Exception {
        QueuedAuditTrail.Entry started = trail.record("x.y");
        Thread.sleep(30);
        Instant before = Instant.now();
        started.commit();

        assertThat(written.get(0).occurredAt()).isBefore(before);
    }

    @Test
    void aRefusedOrFailedAttemptIsMarkedAsSuch() {
        trail.record("member.remove").subject("user", "U9").outcome("denied").commit();
        trail.record("member.remove").subject("user", "U8").outcome("FAILED").commit();

        assertThat(written).extracting(AuditEntry::outcome).containsExactly("DENIED", "FAILED");
        assertThat(written).extracting(AuditEntry::success).containsExactly(false, false);
        assertThat(written).extracting(AuditEntry::severity).containsExactly("WARN", "WARN");
    }

    @Test
    void theActorCanBeNamedExplicitlyForWorkDoneByTheSystem() {
        trail.record("subscription.expire").actor("system", "SYSTEM").subject("user", "U5").commit();

        assertThat(written.get(0).actorId()).isEqualTo("system");
        assertThat(written.get(0).actorType()).isEqualTo("SYSTEM");
    }

    @Test
    void withoutACallerTheActionIsAttributedToTheSystem() {
        QueuedAuditTrail background = new QueuedAuditTrail(writer, () -> AuditCaller.NONE);

        background.record("report.generate").commit();

        assertThat(written.get(0).actorType()).isEqualTo("SYSTEM");
        assertThat(written.get(0).actorId()).isNull();
    }

    @Test
    void veryLongValuesAreCutAndNullsAreKept() {
        trail.record("x.y").change("notes", null, "n".repeat(5_000)).commit();

        AuditChange change = written.get(0).changes().get(0);
        assertThat(change.from()).isNull();
        assertThat(change.to()).hasSize(1_000);
    }

    @Test
    void aBrokenCallerSourceNeverBreaksTheCaller() {
        QueuedAuditTrail broken = new QueuedAuditTrail(writer, () -> { throw new IllegalStateException("boom"); });

        broken.record("x.y").commit();   // must not throw

        assertThat(written).isEmpty();
    }

    @Test
    void recordingInsideARequestMarksItSoTheAutomaticEntryIsLeftOut() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request));

        trail.record("x.y").commit();

        assertThat(request.getAttribute(QueuedAuditTrail.RECORDED_ATTRIBUTE)).isEqualTo(Boolean.TRUE);
    }
}
