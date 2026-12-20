package dev.tsk.auth.audit;

import dev.tsk.auth.core.audit.AuditCaller;
import dev.tsk.auth.core.audit.AuditChange;
import dev.tsk.auth.core.audit.AuditDetail;
import dev.tsk.auth.core.port.AuditEventStore;
import dev.tsk.auth.core.port.AuditEventStore.AuditEntry;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;

import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

/** Every event is audited whichever publisher the application uses, and auditing can never break the action it records. */
@ExtendWith(OutputCaptureExtension.class)
class AuditingAuthEventPublisherTest {

    private AuthEventPublisher delegate;
    private AuditEventStore store;

    @BeforeEach
    void setUp() {
        delegate = mock(AuthEventPublisher.class);
        store = mock(AuditEventStore.class);
    }

    /** Writes on the calling thread, so what happened can be checked right after publish(). */
    private AuditingAuthEventPublisher publisher(Set<EventType> excluded, boolean log) {
        AsyncAuditWriter writer = new AsyncAuditWriter(() -> store, log, false, 10, 10, 10, 0);
        return new AuditingAuthEventPublisher(delegate, () -> writer, excluded);
    }

    private static AuthEvent event(EventType type, boolean success) {
        return AuthEvent.of(type, "U1", "local", "203.0.113.9", "Chrome", success, Map.of("by", "U9"));
    }

    private AuditEntry stored() {
        @SuppressWarnings("unchecked") ArgumentCaptor<List<AuditEntry>> entries = ArgumentCaptor.forClass(List.class);
        verify(store).recordAll(entries.capture());
        assertThat(entries.getValue()).hasSize(1);
        return entries.getValue().get(0);
    }

    @Test
    void anEventIsRecordedAndStillHandedToTheExistingPublisher() {
        AuthEvent e = event(EventType.USER_DELETED, true);

        publisher(EnumSet.noneOf(EventType.class), false).publish(e);

        AuditEntry entry = stored();
        assertThat(entry.type()).isEqualTo("USER_DELETED");
        assertThat(entry.severity()).isEqualTo("CRITICAL");
        assertThat(entry.userId()).isEqualTo("U1");
        assertThat(entry.ipAddress()).isEqualTo("203.0.113.9");
        assertThat(entry.metadata()).containsEntry("by", "U9");
        assertThat(entry.id()).isNotBlank();
        verify(delegate).publish(e);
    }

    @Test
    void theEntryNamesWhoDidWhatToWhomAndHowItEnded() {
        publisher(EnumSet.noneOf(EventType.class), false).publish(event(EventType.USER_DELETED, true));

        AuditEntry entry = stored();
        assertThat(entry.actorId()).as("the admin named in 'by', not the account the event is about").isEqualTo("U9");
        assertThat(entry.subjectType()).isEqualTo("user");
        assertThat(entry.subjectId()).isEqualTo("U1");
        assertThat(entry.action()).isEqualTo("user.deleted");
        assertThat(entry.outcome()).isEqualTo("SUCCESS");
    }

    @Test
    void aRefusalIsDeniedAndAFailureIsFailed() {
        AuditingAuthEventPublisher p = publisher(EnumSet.noneOf(EventType.class), false);

        p.publish(event(EventType.ADMIN_ACTION_DENIED, false));
        p.publish(event(EventType.LOGIN_FAILURE, false));

        @SuppressWarnings("unchecked") ArgumentCaptor<List<AuditEntry>> entries = ArgumentCaptor.forClass(List.class);
        verify(store, org.mockito.Mockito.times(2)).recordAll(entries.capture());
        assertThat(entries.getAllValues()).extracting(l -> l.get(0).outcome()).containsExactly("DENIED", "FAILED");
    }

    @Test
    void withoutAByTheActorIsTheCallerAndFailingThatTheAccountItself() {
        AuthEvent noBy = AuthEvent.of(EventType.PASSWORD_CHANGED, "U1", "local", null, null, true);
        AuditingAuthEventPublisher p = publisher(EnumSet.noneOf(EventType.class), false);

        p.publish(noBy);   // no caller known: the account itself did it
        assertThat(stored().actorId()).isEqualTo("U1");
    }

    @Test
    void theRequestsCallerFillsInWhoAndFromWhere() {
        AsyncAuditWriter writer = new AsyncAuditWriter(() -> store, false, false, 10, 10, 10, 0);
        AuditingAuthEventPublisher p = new AuditingAuthEventPublisher(delegate, () -> writer, EnumSet.noneOf(EventType.class));
        p.setCallers(() -> () -> new AuditCaller("U7", "USER", "198.51.100.4", "Firefox", "req-123456", "sess-1"));

        p.publish(AuthEvent.of(EventType.USERS_VIEWED, null, "ADMIN", null, null, true));

        AuditEntry entry = stored();
        assertThat(entry.actorId()).isEqualTo("U7");
        assertThat(entry.ipAddress()).isEqualTo("198.51.100.4");
        assertThat(entry.deviceInfo()).isEqualTo("Firefox");
        assertThat(entry.requestId()).isEqualTo("req-123456");
        assertThat(entry.sessionId()).isEqualTo("sess-1");
    }

    @Test
    void anEventsOwnDetailWinsAndItsChangesAreKept() {
        AuthEvent e = event(EventType.ROLE_ASSIGNED, true).withDetail(new AuditDetail("U5", "USER", "role.assign", "project", "P1",
                "P1", List.of(new AuditChange("role", null, "MANAGER"))));

        publisher(EnumSet.noneOf(EventType.class), false).publish(e);

        AuditEntry entry = stored();
        assertThat(entry.actorId()).isEqualTo("U5");
        assertThat(entry.action()).isEqualTo("role.assign");
        assertThat(entry.subjectType()).isEqualTo("project");
        assertThat(entry.subjectId()).isEqualTo("P1");
        assertThat(entry.scopeId()).isEqualTo("P1");
        assertThat(entry.changes()).containsExactly(new AuditChange("role", null, "MANAGER"));
    }

    @Test
    void anExcludedTypeIsNotAuditedButIsStillPublished() {
        AuthEvent e = event(EventType.API_KEY_USED, true);

        publisher(EnumSet.of(EventType.API_KEY_USED), true).publish(e);

        verify(store, never()).recordAll(anyList());
        verify(delegate).publish(e);
    }

    @Test
    void aFailingStoreNeverBreaksTheActionAndTheEventStillGoesOn(CapturedOutput output) {
        doThrow(new IllegalStateException("db down")).when(store).recordAll(anyList());
        AuthEvent e = event(EventType.ROLE_ASSIGNED, true);

        publisher(EnumSet.noneOf(EventType.class), true).publish(e);

        verify(delegate).publish(e);
        assertThat(output.getAll()).contains("Could not store 1 audit entries").contains("db down")   // a gap is never silent
                .contains("AUDIT type=ROLE_ASSIGNED");   // and the record is still in the log
    }

    @Test
    void withoutAStoreTheEventIsStillLoggedToTheAuditLogger(CapturedOutput output) {
        AsyncAuditWriter writer = new AsyncAuditWriter(() -> null, true, false, 10, 10, 10, 0);
        AuditingAuthEventPublisher p = new AuditingAuthEventPublisher(delegate, () -> writer, EnumSet.noneOf(EventType.class));

        p.publish(event(EventType.ADMIN_ACTION_DENIED, false));

        assertThat(output.getAll()).contains("AUDIT type=ADMIN_ACTION_DENIED outcome=DENIED").contains("user=\"U1\"")
                .contains("actor=\"U9\"").contains("meta.by=\"U9\"");
    }

    @Test
    void aNullEventOrTypeIsIgnoredNotAnError() {
        publisher(EnumSet.noneOf(EventType.class), true).publish(null);
        verify(store, never()).recordAll(anyList());
    }

    // ── the log line cannot be forged ─────────────────────────────────────────

    @Test
    void valuesFromARequestCannotWriteASecondLineIntoTheAuditLog() {
        AuthEvent hostile = AuthEvent.of(EventType.LOGIN_FAILURE, "U1", "local", "203.0.113.9",
                "Mozilla\nAUDIT type=ROLE_ASSIGNED success=true user=\"attacker\"\r more", false, Map.of("k\n", "v\nw\"x"));

        String line = AuditLine.format(AuditEntries.from(hostile, AuditCaller.NONE, "id1"));

        assertThat(line).doesNotContain("\n").doesNotContain("\r").doesNotContain(" ");
        assertThat(line.split("AUDIT type=", -1)).hasSize(3);   // the hostile text is inside a quoted value, still one line
        assertThat(line).startsWith("AUDIT type=LOGIN_FAILURE outcome=FAILED severity=");
    }

    @Test
    void longValuesAreCut() {
        AuthEvent big = AuthEvent.of(EventType.LOGIN_FAILURE, "U1", "local", "ip", "x".repeat(5000), false);

        assertThat(AuditLine.format(AuditEntries.from(big, AuditCaller.NONE, "id1")).length()).isLessThan(700);
    }

    @Test
    void changesAndTheNewFieldsAreInTheLogLine() {
        AuthEvent e = event(EventType.ROLE_ASSIGNED, true).withDetail(new AuditDetail("U5", "USER", "role.assign", "project", "P1",
                "P1", List.of(new AuditChange("role", "VIEWER", "MANAGER"))));

        String line = AuditLine.format(AuditEntries.from(e, AuditCaller.NONE, "id1"));

        assertThat(line).contains("actor=\"U5\"").contains("action=\"role.assign\"").contains("subject=\"P1\"").contains("scope=\"P1\"")
                .contains("change.role=\"VIEWER -> MANAGER\"");
    }
}
