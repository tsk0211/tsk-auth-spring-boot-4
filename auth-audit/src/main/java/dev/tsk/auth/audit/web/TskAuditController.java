package dev.tsk.auth.audit.web;

import dev.tsk.auth.core.model.PageResult;
import dev.tsk.auth.core.port.AuditEventStore;
import dev.tsk.auth.core.port.AuditEventStore.AuditEntry;
import dev.tsk.auth.core.port.AuditEventStore.AuditQuery;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.spring.authorize.Authorize;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.RestController;

import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.UncheckedIOException;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.security.Principal;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Default {@link AuditApi}: reads the stored audit trail for administrators holding {@code system:audit}, and exports it for
 * those holding {@code system:audit-export} (the OWNER and the AUDITOR role). Reading and exporting are themselves recorded.
 */
@RestController
public class TskAuditController implements AuditApi {

    /** The most entries one page returns, whatever size asks for. */
    public static final int MAX_PAGE_SIZE = 100;
    /** The most rows one export contains unless {@code tsk.auth.audit.export-max-rows} says otherwise. */
    public static final int DEFAULT_EXPORT_MAX_ROWS = 100_000;

    private static final int EXPORT_CHUNK = 500;
    private static final int ACCESS_REPLAY_MAX_EVENTS = 5_000;

    private final AuditEventStore store;
    private final AuthEventPublisher events;
    private final int exportMaxRows;

    public TskAuditController(AuditEventStore store, AuthEventPublisher events) {
        this(store, events, DEFAULT_EXPORT_MAX_ROWS);
    }

    public TskAuditController(AuditEventStore store, AuthEventPublisher events, int exportMaxRows) {
        this.store = store;
        this.events = events;
        this.exportMaxRows = Math.max(1, exportMaxRows);
    }

    @Override
    @Authorize("system:audit")
    public ResponseEntity<?> list(String type, String userId, String actor, String action, String subjectType, String subjectId,
                                  String scope, String outcome, String from, String to, int page, int size, Principal principal) {
        try {
            AuditQuery q = AuditFilters.query(type, userId, actor, null, action, subjectType, subjectId, scope, outcome, from, to, page, size);
            return page(q, principal, AuditFilters.filters(q));
        } catch (AuditFilters.BadFilter e) {
            return bad(e.getMessage());
        }
    }

    @Override
    @Authorize("system:audit")
    public ResponseEntity<?> forUser(String userId, String as, String from, String to, int page, int size, Principal principal) {
        try {
            String mode = as == null ? "any" : as.trim().toLowerCase(Locale.ROOT);
            AuditQuery q = switch (mode) {
                case "actor" -> AuditFilters.query(null, null, userId, null, null, null, null, null, null, from, to, page, size);
                case "subject" -> AuditFilters.query(null, userId, null, null, null, null, null, null, null, from, to, page, size);
                case "any" -> AuditFilters.query(null, null, null, userId, null, null, null, null, null, from, to, page, size);
                default -> throw new AuditFilters.BadFilter("as must be actor, subject or any");
            };
            return page(q, principal, AuditFilters.filters(q));
        } catch (AuditFilters.BadFilter e) {
            return bad(e.getMessage());
        }
    }

    @Override
    @Authorize("system:audit-export")
    public ResponseEntity<?> export(String format, String type, String userId, String actor, String involving, String action,
                                    String subjectType, String subjectId, String scope, String outcome, String from, String to,
                                    Principal principal, HttpServletResponse response) {
        boolean csv;
        AuditQuery q;
        try {
            String f = format == null ? "csv" : format.trim().toLowerCase(Locale.ROOT);
            if (!f.equals("csv") && !f.equals("ndjson")) throw new AuditFilters.BadFilter("format must be csv or ndjson");
            csv = f.equals("csv");
            q = AuditFilters.query(type, userId, actor, involving, action, subjectType, subjectId, scope, outcome, from, to, 0, 1);
        } catch (AuditFilters.BadFilter e) {
            return bad(e.getMessage());
        }

        String exporter = principal != null ? principal.getName() : null;
        Map<String, String> meta = new LinkedHashMap<>(AuditFilters.filters(q));
        meta.put("format", csv ? "csv" : "ndjson");
        meta.put("by", exporter == null ? "" : exporter);
        // recorded before anything leaves: an export that is abandoned half way was still requested
        Map<String, String> started = new LinkedHashMap<>(meta);
        started.put("phase", "started");
        events.publish(AuthEvent.of(EventType.AUDIT_EXPORTED, exporter, "ADMIN", null, null, true, started));

        // Written on the request thread, not through an async StreamingResponseBody: Spring would dispatch the request again
        // once the stream is started, and the security chain would check the caller again without their sign-in.
        String name = "audit-" + LocalDate.now(ZoneOffset.UTC) + (csv ? ".csv" : ".ndjson");
        response.setStatus(200);
        response.setHeader(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + name + "\"");
        response.setHeader("X-Export-Max-Rows", String.valueOf(exportMaxRows));
        response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
        response.setContentType((csv ? "text/csv" : "application/x-ndjson") + ";charset=UTF-8");

        long rows = 0;
        boolean truncated = false;
        try {
            Writer w = new OutputStreamWriter(response.getOutputStream(), StandardCharsets.UTF_8);
            if (csv) w.write(AuditCsv.HEADER + "\r\n");
            Instant afterTime = null;
            String afterId = null;
            while (true) {
                int want = (int) Math.min(EXPORT_CHUNK, exportMaxRows - rows);
                if (want <= 0) {
                    truncated = !store.findAfter(q, afterTime, afterId, 1).isEmpty();
                    break;
                }
                List<AuditEntry> chunk = store.findAfter(q, afterTime, afterId, want);
                if (chunk.isEmpty()) break;
                for (AuditEntry e : chunk) {
                    w.write(csv ? AuditCsv.row(e) : dev.tsk.auth.audit.AuditRows.json(e));
                    w.write(csv ? "\r\n" : "\n");
                    rows++;
                }
                AuditEntry last = chunk.get(chunk.size() - 1);
                afterTime = last.occurredAt();
                afterId = last.id();
                w.flush();
            }
            w.flush();
        } catch (IOException e) {
            throw new UncheckedIOException(e);   // the client went away; the finished event below says how far it got
        } finally {
            Map<String, String> finished = new LinkedHashMap<>(meta);
            finished.put("phase", "finished");
            finished.put("rows", String.valueOf(rows));
            if (truncated) finished.put("truncated", "true");
            events.publish(AuthEvent.of(EventType.AUDIT_EXPORTED, exporter, "ADMIN", null, null, true, finished));
        }
        return null;   // the response has been written
    }

    @Override
    @Authorize("system:audit")
    public ResponseEntity<?> accessAt(String userId, String at, Principal principal) {
        Instant when;
        try {
            when = Instant.parse(at == null ? "" : at.trim());
        } catch (DateTimeParseException e) {
            return bad("at must be an ISO-8601 instant, for example 2026-10-07T10:30:00Z");
        }
        if (userId == null || userId.isBlank()) return bad("userId is required");

        // Replay the grants and revocations of roles recorded up to that moment, oldest first.
        List<AuditEntry> history = new ArrayList<>();
        for (EventType type : List.of(EventType.ROLE_ASSIGNED, EventType.ROLE_REMOVED)) {
            AuditQuery q = new AuditQuery(type.name(), userId.trim(), null, when.plusMillis(1), 0, 1);
            Instant afterTime = null;
            String afterId = null;
            while (history.size() < ACCESS_REPLAY_MAX_EVENTS) {
                List<AuditEntry> chunk = store.findAfter(q, afterTime, afterId, EXPORT_CHUNK);
                if (chunk.isEmpty()) break;
                history.addAll(chunk);
                AuditEntry last = chunk.get(chunk.size() - 1);
                afterTime = last.occurredAt();
                afterId = last.id();
            }
        }
        history.sort(Comparator.comparing(AuditEntry::occurredAt).thenComparing(AuditEntry::id));

        Map<String, Map<String, Object>> held = new LinkedHashMap<>();
        int unpaired = 0;
        for (AuditEntry e : history) {
            String relationshipId = e.metadata().get("relationshipId");
            if (relationshipId == null || relationshipId.isBlank()) {
                unpaired++;
                continue;
            }
            if (EventType.ROLE_ASSIGNED.name().equals(e.type())) {
                Map<String, Object> grant = new LinkedHashMap<>();
                grant.put("role", e.metadata().get("role"));
                grant.put("effect", e.metadata().get("effect"));
                grant.put("resource", e.metadata().get("resource"));
                grant.put("grantedAt", e.occurredAt().toString());
                grant.put("grantedBy", e.actorId());
                held.put(relationshipId, grant);
            } else {
                held.remove(relationshipId);
            }
        }

        events.publish(AuthEvent.of(EventType.AUDIT_VIEWED, principal != null ? principal.getName() : null, "ADMIN", null, null, true,
                Map.of("view", "access-at", "userId", userId.trim(), "at", when.toString())));

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("userId", userId.trim());
        body.put("at", when.toString());
        body.put("roles", new ArrayList<>(held.values()));
        body.put("eventsReplayed", history.size() - unpaired);
        // Roles given by startup configuration (the owner) and grants made before the trail recorded relationship ids are not in it.
        if (unpaired > 0) body.put("note", unpaired + " earlier role events could not be matched and are not reflected.");
        return ResponseEntity.ok(body);
    }

    // ── Reading ─────────────────────────────────────────────────────────────────

    private ResponseEntity<?> page(AuditQuery q, Principal principal, Map<String, String> filters) {
        PageResult<AuditEntry> result = store.find(q);

        // Reading the trail is itself something worth recording (who looked at what, and when)
        events.publish(AuthEvent.of(EventType.AUDIT_VIEWED, principal != null ? principal.getName() : null, "ADMIN", null, null,
                true, filters));

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("items", result.items());
        body.put("page", result.page());
        body.put("size", result.size());
        body.put("total", result.total());
        body.put("totalPages", result.totalPages());
        return ResponseEntity.ok(body);
    }

    private static ResponseEntity<?> bad(String message) {
        return ResponseEntity.badRequest().body(Map.of("success", false, "message", message));
    }
}
