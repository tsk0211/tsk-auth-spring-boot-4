package dev.tsk.auth.audit.web;

import dev.tsk.auth.core.model.PageResult;
import dev.tsk.auth.core.port.AuditEventStore;
import dev.tsk.auth.core.port.AuditEventStore.AuditEntry;
import dev.tsk.auth.core.port.AuditEventStore.AuditQuery;
import dev.tsk.auth.spring.security.ApiKeyCallers;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.RestController;

import java.security.Principal;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Default {@link AccountActivityApi}. Only the caller's own account, never an API key's. What the person did is shown in full
 * (when, what, from where); what someone else did to the account is shown without who did it or from where.
 */
@RestController
public class TskAccountActivityController implements AccountActivityApi {

    public static final int MAX_PAGE_SIZE = 100;

    private final AuditEventStore store;

    public TskAccountActivityController(AuditEventStore store) {
        this.store = store;
    }

    /** 401 without a caller, 403 for someone else's account or for an API key (a key authenticates as its owner); null when allowed. */
    private static ResponseEntity<?> deny(String pathId, Principal caller) {
        return switch (dev.tsk.auth.core.api.AccountAccess.check(pathId, caller)) {
            case ALLOWED -> ApiKeyCallers.is(caller)
                    ? body(HttpStatus.FORBIDDEN, "API keys cannot read the account's activity. Sign in as the user.") : null;
            case UNAUTHENTICATED -> body(HttpStatus.UNAUTHORIZED, "Authentication required");
            case FORBIDDEN -> body(HttpStatus.FORBIDDEN, "Not your account");
        };
    }

    private static ResponseEntity<?> body(HttpStatus status, String message) {
        return ResponseEntity.status(status).body(Map.of("success", false, "message", message));
    }

    @Override
    public ResponseEntity<?> activity(String id, String from, String to, int page, int size, Principal principal) {
        ResponseEntity<?> denied = deny(id, principal);
        if (denied != null) return denied;
        Instant fromInstant;
        Instant toInstant;
        try {
            fromInstant = from == null || from.isBlank() ? null : Instant.parse(from.trim());
            toInstant = to == null || to.isBlank() ? null : Instant.parse(to.trim());
        } catch (DateTimeParseException e) {
            return ResponseEntity.badRequest().body(Map.of("success", false, "message", "from and to must be ISO-8601 instants, for example 2026-10-07T00:00:00Z"));
        }
        int safeSize = size <= 0 ? 20 : Math.min(size, MAX_PAGE_SIZE);
        PageResult<AuditEntry> result = store.find(new AuditQuery(null, null, null, id, null, null, null, null, null,
                fromInstant, toInstant, Math.max(0, page), safeSize));

        List<Map<String, Object>> items = new ArrayList<>();
        for (AuditEntry e : result.items()) {
            boolean mine = id.equals(e.actorId());
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("at", e.occurredAt().toString());
            item.put("action", e.action() != null ? e.action() : e.type());
            item.put("outcome", e.outcome());
            item.put("doneBy", mine ? "you" : "someone else");
            if (mine) {
                item.put("ipAddress", e.ipAddress());
                item.put("device", e.deviceInfo());
            }
            items.add(item);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("items", items);
        body.put("page", result.page());
        body.put("size", result.size());
        body.put("total", result.total());
        body.put("totalPages", result.totalPages());
        return ResponseEntity.ok(body);
    }
}
