package dev.tsk.auth.audit.web;

import dev.tsk.auth.audit.web.TskAuditController;
import dev.tsk.auth.core.audit.AuditChange;
import dev.tsk.auth.core.port.AuditEventStore;
import dev.tsk.auth.core.port.AuditEventStore.AuditEntry;
import dev.tsk.auth.core.port.AuditEventStore.AuditQuery;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** Exporting the trail (CSV and NDJSON), the per-person view, and "what could they do at that moment". */
class TskAuditControllerExportTest {

    private AuditEventStore store;
    private AuthEventPublisher events;
    private final UsernamePasswordAuthenticationToken auditor = new UsernamePasswordAuthenticationToken("AUD1", null, List.of());
    private static final Instant T = Instant.parse("2026-04-01T10:00:00Z");

    /** A store holding {@code rows} entries, served newest first by keyset like the real ones. */
    private void storeWith(List<AuditEntry> rows) {
        List<AuditEntry> sorted = new ArrayList<>(rows);
        sorted.sort(Comparator.comparing(AuditEntry::occurredAt).thenComparing(AuditEntry::id).reversed());
        when(store.findAfter(any(), any(), any(), anyInt())).thenAnswer(inv -> {
            Instant t = inv.getArgument(1);
            String id = inv.getArgument(2);
            int limit = inv.getArgument(3);
            return sorted.stream()
                    .filter(e -> t == null || e.occurredAt().isBefore(t) || (e.occurredAt().equals(t) && e.id().compareTo(id) < 0))
                    .limit(limit).toList();
        });
    }

    private static AuditEntry row(String id, Instant at, String actor, String action, List<AuditChange> changes) {
        return new AuditEntry(id, at, "ACTION", "INFO", actor, null, "203.0.113.9", "Chrome", true, Map.of("m", "v"),
                actor, "USER", action, "workspace", "W1", "W1", "SUCCESS", "req-" + id, null, changes);
    }

    @BeforeEach
    void setUp() {
        store = mock(AuditEventStore.class);
        events = mock(AuthEventPublisher.class);
    }

    /** What an export answered: the status, the headers and the text, whether it was written to the response or returned as an error. */
    private record Out(org.springframework.mock.web.MockHttpServletResponse raw, ResponseEntity<?> error) {
        HttpStatus getStatusCode() { return error != null ? HttpStatus.valueOf(error.getStatusCode().value()) : HttpStatus.valueOf(raw.getStatus()); }
        String header(String name) { return raw.getHeader(name); }
        String contentType() { return raw.getContentType(); }
        String text() throws Exception { return raw.getContentAsString(StandardCharsets.UTF_8); }
    }

    private Out exportAll(TskAuditController c, String format, String type, String userId, String actor, String involving,
                          String action, String subjectType, String subjectId, String scope, String outcome, String from, String to) {
        org.springframework.mock.web.MockHttpServletResponse raw = new org.springframework.mock.web.MockHttpServletResponse();
        ResponseEntity<?> error = c.export(format, type, userId, actor, involving, action, subjectType, subjectId, scope, outcome,
                from, to, auditor, raw);
        return new Out(raw, error);
    }

    private String body(Out out) throws Exception {
        return out.text();
    }

    private Out export(TskAuditController c, String format, String actor, String from, String to) {
        return exportAll(c, format, null, null, actor, null, null, null, null, null, null, from, to);
    }

    @Test
    void csvHasAHeaderOneLinePerEntryAndTheChangesSpelledOut() throws Exception {
        storeWith(List.of(row("e1", T, "U1", "workspace.rename", List.of(new AuditChange("name", "Old", "New"))),
                row("e2", T.plusSeconds(5), "U2", "member.remove", List.of())));
        TskAuditController c = new TskAuditController(store, events, 1000);

        Out response = export(c, "csv", null, null, null);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(response.header("Content-Disposition")).startsWith("attachment; filename=\"audit-").endsWith(".csv\"");
        assertThat(response.contentType()).startsWith("text/csv");
        List<String> lines = body(response).lines().toList();
        assertThat(lines.get(0)).startsWith("id,occurredAt,type,action,outcome,actorId");
        assertThat(lines).hasSize(3);
        assertThat(lines.get(1)).startsWith("e2,2026-04-01T10:00:05Z,ACTION,member.remove,SUCCESS,U2");   // newest first
        assertThat(lines.get(2)).contains("workspace.rename").contains("name: Old -> New");
    }

    @Test
    void ndjsonIsOneJsonObjectPerLine() throws Exception {
        storeWith(List.of(row("e1", T, "U1", "workspace.rename", List.of(new AuditChange("name", "Old", "New")))));
        TskAuditController c = new TskAuditController(store, events, 1000);

        Out response = export(c, "ndjson", null, null, null);

        assertThat(response.contentType()).startsWith("application/x-ndjson");
        List<String> lines = body(response).lines().toList();
        assertThat(lines).hasSize(1);
        assertThat(new com.fasterxml.jackson.databind.ObjectMapper().readTree(lines.get(0)).path("changes").get(0).path("to").asText()).isEqualTo("New");
    }

    @Test
    void aSpreadsheetCannotBeMadeToRunAFormulaFromAnAuditedValue() throws Exception {
        storeWith(List.of(new AuditEntry("e1", T, "ACTION", "INFO", "U1", null, null, "=HYPERLINK(\"http://evil\")", true, Map.of(),
                "U1", "USER", "x.y", null, null, null, "SUCCESS", null, null, List.of())));
        TskAuditController c = new TskAuditController(store, events, 1000);

        String csv = body(export(c, "csv", null, null, null));

        assertThat(csv).doesNotContain(",=HYPERLINK").contains("\"'=HYPERLINK(\"\"http://evil\"\")\"");
        assertThat(AuditCsv.cell("+1")).isEqualTo("'+1");
        assertThat(AuditCsv.cell("a,b")).isEqualTo("\"a,b\"");
        assertThat(AuditCsv.cell(null)).isEmpty();
    }

    @Test
    void anExportIsCappedAtTheConfiguredRowsAndSaysSo() throws Exception {
        List<AuditEntry> rows = new ArrayList<>();
        for (int i = 0; i < 40; i++) rows.add(row(String.format("e%02d", i), T.plusSeconds(i), "U1", "x.y", List.of()));
        storeWith(rows);
        TskAuditController c = new TskAuditController(store, events, 25);

        Out response = export(c, "csv", null, null, null);
        List<String> lines = body(response).lines().toList();

        assertThat(lines).hasSize(26);   // header + 25
        assertThat(response.header("X-Export-Max-Rows")).isEqualTo("25");
        ArgumentCaptor<AuthEvent> e = ArgumentCaptor.forClass(AuthEvent.class);
        verify(events, org.mockito.Mockito.times(2)).publish(e.capture());
        assertThat(e.getAllValues().get(1).metadata()).containsEntry("phase", "finished").containsEntry("rows", "25").containsEntry("truncated", "true");
    }

    @Test
    void anExportIsRecordedBeforeAndAfterWithTheFiltersAndTheRowCount() throws Exception {
        storeWith(List.of(row("e1", T, "U1", "x.y", List.of()), row("e2", T.plusSeconds(1), "U1", "x.y", List.of())));
        TskAuditController c = new TskAuditController(store, events, 1000);

        Out response = export(c, "csv", "U1", "2026-01-01T00:00:00Z", "2026-07-01T00:00:00Z");
        body(response);

        ArgumentCaptor<AuthEvent> e = ArgumentCaptor.forClass(AuthEvent.class);
        verify(events, org.mockito.Mockito.times(2)).publish(e.capture());
        AuthEvent started = e.getAllValues().get(0);
        AuthEvent finished = e.getAllValues().get(1);
        assertThat(started.type()).isEqualTo(EventType.AUDIT_EXPORTED);
        assertThat(started.userId()).isEqualTo("AUD1");
        assertThat(started.metadata()).containsEntry("phase", "started").containsEntry("actor", "U1")
                .containsEntry("from", "2026-01-01T00:00:00Z").containsEntry("format", "csv").containsEntry("by", "AUD1");
        assertThat(finished.metadata()).containsEntry("phase", "finished").containsEntry("rows", "2");
    }

    @Test
    void theFiltersReachTheStore() throws Exception {
        storeWith(List.of());
        TskAuditController c = new TskAuditController(store, events, 1000);

        body(exportAll(c, "csv", "action", null, "U1", "U2", "workspace.rename", "workspace", "W1", "P1", "denied",
                "2026-01-01T00:00:00Z", "2026-07-01T00:00:00Z"));

        ArgumentCaptor<AuditQuery> q = ArgumentCaptor.forClass(AuditQuery.class);
        verify(store, atLeastOnce()).findAfter(q.capture(), any(), any(), anyInt());
        AuditQuery used = q.getValue();
        assertThat(used.type()).isEqualTo("ACTION");
        assertThat(used.actorId()).isEqualTo("U1");
        assertThat(used.involving()).isEqualTo("U2");
        assertThat(used.action()).isEqualTo("workspace.rename");
        assertThat(used.subjectType()).isEqualTo("workspace");
        assertThat(used.subjectId()).isEqualTo("W1");
        assertThat(used.scopeId()).isEqualTo("P1");
        assertThat(used.outcome()).isEqualTo("DENIED");
    }

    @Test
    void aBadFormatOrFilterIsA400AndNothingIsExportedOrRecorded() {
        TskAuditController c = new TskAuditController(store, events, 1000);

        assertThat(export(c, "xml", null, null, null).getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(export(c, "csv", null, "last-week", null).getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(exportAll(c, "csv", "NOPE", null, null, null, null, null, null, null, null, null, null).getStatusCode())
                .isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(exportAll(c, "csv", null, null, null, null, null, null, null, null, "maybe", null, null).getStatusCode())
                .isEqualTo(HttpStatus.BAD_REQUEST);
        verify(events, never()).publish(any());
        verify(store, never()).findAfter(any(), any(), any(), anyInt());
    }

    @Test
    void theExportWorksThroughRealSpringMvcNotJustWhenCalledDirectly() throws Exception {
        storeWith(List.of(row("e1", T, "U1", "workspace.rename", List.of(new AuditChange("name", "Old", "New")))));
        org.springframework.test.web.servlet.MockMvc mvc = org.springframework.test.web.servlet.setup.MockMvcBuilders
                .standaloneSetup(new TskAuditController(store, events, 1000)).build();

        String csv = mvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get("/admin/audit/export")
                .param("format", "csv").principal(auditor)).andReturn().getResponse().getContentAsString();

        assertThat(csv).contains("workspace.rename").contains("name: Old -> New");
        // and a bad filter is a readable 400 rather than a 500
        org.springframework.mock.web.MockHttpServletResponse bad = mvc.perform(
                org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get("/admin/audit/export").param("format", "xml")
                        .principal(auditor)).andReturn().getResponse();
        assertThat(bad.getStatus()).isEqualTo(400);
    }

    // ── one person ──────────────────────────────────────────────────────────────

    @Test
    void forUserAsActorSubjectOrAnyUsesTheRightFilter() {
        when(store.find(any())).thenReturn(new dev.tsk.auth.core.model.PageResult<>(List.of(), 0, 50, 0));
        TskAuditController c = new TskAuditController(store, events, 1000);

        c.forUser("U1", "actor", "2025-10-01T00:00:00Z", null, 0, 50, auditor);
        c.forUser("U1", "subject", null, null, 0, 50, auditor);
        c.forUser("U1", "any", null, null, 0, 50, auditor);
        c.forUser("U1", null, null, null, 0, 50, auditor);

        ArgumentCaptor<AuditQuery> q = ArgumentCaptor.forClass(AuditQuery.class);
        verify(store, org.mockito.Mockito.times(4)).find(q.capture());
        assertThat(q.getAllValues().get(0).actorId()).isEqualTo("U1");
        assertThat(q.getAllValues().get(0).from()).isEqualTo(Instant.parse("2025-10-01T00:00:00Z"));
        assertThat(q.getAllValues().get(0).involving()).isNull();
        assertThat(q.getAllValues().get(1).userId()).isEqualTo("U1");
        assertThat(q.getAllValues().get(2).involving()).isEqualTo("U1");
        assertThat(q.getAllValues().get(3).involving()).isEqualTo("U1");
        assertThat(c.forUser("U1", "everyone", null, null, 0, 50, auditor).getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
    }

    // ── access at a moment ──────────────────────────────────────────────────────

    private static AuditEntry grant(String id, Instant at, String relationship, String role, String effect, String by) {
        return new AuditEntry(id, at, "ROLE_ASSIGNED", "HIGH", "U1", "ADMIN", null, null, true,
                Map.of("relationshipId", relationship, "role", role, "effect", effect, "resource", "global:*"), by, "USER",
                "role.assign", "user", "U1", null, "SUCCESS", null, null, List.of());
    }

    private static AuditEntry revoke(String id, Instant at, String relationship, String by) {
        return new AuditEntry(id, at, "ROLE_REMOVED", "HIGH", "U1", "ADMIN", null, null, true,
                Map.of("relationshipId", relationship, "role", "MANAGER"), by, "USER", "role.revoke", "user", "U1", null, "SUCCESS",
                null, null, List.of());
    }

    @Test
    void accessAtReplaysGrantsAndRevocationsUpToThatMoment() {
        AuditEntry granted = grant("g1", T, "R1", "MANAGER", "ALLOW", "OWNER1");
        AuditEntry other = grant("g2", T.plusSeconds(100), "R2", "VIEWER", "ALLOW", "OWNER1");
        AuditEntry removed = revoke("r1", T.plusSeconds(200), "R1", "OWNER1");
        when(store.findAfter(any(), any(), any(), anyInt())).thenAnswer(inv -> {
            AuditQuery q = inv.getArgument(0);
            if (inv.getArgument(1) != null) return List.of();   // a single page is enough here
            List<AuditEntry> all = List.of(removed, other, granted);
            return all.stream().filter(e -> e.type().equals(q.type()) && e.occurredAt().isBefore(q.to())).toList();
        });
        TskAuditController c = new TskAuditController(store, events, 1000);

        Map<String, Object> before = mapBody(c.accessAt("U1", T.plusSeconds(50).toString(), auditor));
        Map<String, Object> middle = mapBody(c.accessAt("U1", T.plusSeconds(150).toString(), auditor));
        Map<String, Object> after = mapBody(c.accessAt("U1", T.plusSeconds(250).toString(), auditor));

        assertThat(roles(before)).containsExactly("MANAGER");
        assertThat(roles(middle)).containsExactlyInAnyOrder("MANAGER", "VIEWER");
        assertThat(roles(after)).as("the manager role was revoked at +200s").containsExactly("VIEWER");
        @SuppressWarnings("unchecked") List<Map<String, Object>> held = (List<Map<String, Object>>) middle.get("roles");
        assertThat(held.get(0)).containsEntry("grantedBy", "OWNER1");
    }

    @Test
    void accessAtRejectsABadInstantAndRecordsTheLookup() {
        when(store.findAfter(any(), any(), any(), anyInt())).thenReturn(List.of());
        TskAuditController c = new TskAuditController(store, events, 1000);

        assertThat(c.accessAt("U1", "yesterday", auditor).getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(c.accessAt(" ", T.toString(), auditor).getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        c.accessAt("U1", T.toString(), auditor);

        ArgumentCaptor<AuthEvent> e = ArgumentCaptor.forClass(AuthEvent.class);
        verify(events).publish(e.capture());
        assertThat(e.getValue().type()).isEqualTo(EventType.AUDIT_VIEWED);
        assertThat(e.getValue().metadata()).containsEntry("view", "access-at").containsEntry("userId", "U1");
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> mapBody(ResponseEntity<?> response) {
        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        return (Map<String, Object>) response.getBody();
    }

    @SuppressWarnings("unchecked")
    private static List<String> roles(Map<String, Object> body) {
        return ((List<Map<String, Object>>) body.get("roles")).stream().map(m -> (String) m.get("role")).toList();
    }
}
