package dev.tsk.auth.audit;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.core.port.AuditEventStore.AuditEntry;

import java.util.LinkedHashMap;
import java.util.Map;

/** One audit entry as a JSON object, the same shape in the NDJSON export and in the monthly archive files. */
public final class AuditRows {

    private static final ObjectMapper JSON = new ObjectMapper();

    private AuditRows() {}

    public static Map<String, Object> toMap(AuditEntry e) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("id", e.id());
        row.put("occurredAt", e.occurredAt().toString());
        row.put("type", e.type());
        row.put("severity", e.severity());
        row.put("action", e.action());
        row.put("outcome", e.outcome());
        row.put("success", e.success());
        row.put("actorId", e.actorId());
        row.put("actorType", e.actorType());
        row.put("userId", e.userId());
        row.put("provider", e.provider());
        row.put("subjectType", e.subjectType());
        row.put("subjectId", e.subjectId());
        row.put("scopeId", e.scopeId());
        row.put("ipAddress", e.ipAddress());
        row.put("deviceInfo", e.deviceInfo());
        row.put("requestId", e.requestId());
        row.put("sessionId", e.sessionId());
        row.put("changes", e.changes());
        row.put("metadata", e.metadata());
        return row;
    }

    /** The entry as one line of JSON (no line break inside). */
    public static String json(AuditEntry e) {
        try {
            return JSON.writeValueAsString(toMap(e));
        } catch (Exception ex) {
            return "{\"id\":\"" + e.id() + "\",\"error\":\"unserialisable\"}";
        }
    }
}
