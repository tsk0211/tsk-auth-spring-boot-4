package dev.tsk.auth.audit;

import dev.tsk.auth.core.audit.AuditChange;
import dev.tsk.auth.core.port.AuditEventStore.AuditEntry;

import java.util.Map;
import java.util.TreeMap;

/**
 * One audit entry as one log line of {@code key=value} pairs. Values come from requests (a User-Agent, a username, an
 * email), so line breaks and other control characters are replaced and long values cut: a caller must not be able to
 * write a second, forged line into the audit log.
 */
public final class AuditLine {

    private static final int MAX_VALUE = 200;

    private AuditLine() {}

    public static String format(AuditEntry e) {
        StringBuilder line = new StringBuilder(220);
        line.append("AUDIT type=").append(clean(e.type()))
            .append(" outcome=").append(clean(e.outcome()))
            .append(" severity=").append(clean(e.severity()));
        append(line, "id", e.id());
        append(line, "actor", e.actorId());
        append(line, "actorType", e.actorType());
        append(line, "action", e.action());
        append(line, "user", e.userId());
        append(line, "subjectType", e.subjectType());
        append(line, "subject", e.subjectId());
        append(line, "scope", e.scopeId());
        append(line, "provider", e.provider());
        append(line, "ip", e.ipAddress());
        append(line, "device", e.deviceInfo());
        append(line, "request", e.requestId());
        append(line, "session", e.sessionId());
        for (AuditChange c : e.changes()) {
            append(line, "change." + clean(c.field()), (c.from() == null ? "" : c.from()) + " -> " + (c.to() == null ? "" : c.to()));
        }
        Map<String, String> meta = e.metadata();
        if (meta != null && !meta.isEmpty()) {
            for (Map.Entry<String, String> m : new TreeMap<>(meta).entrySet()) {
                append(line, "meta." + clean(m.getKey()), m.getValue());
            }
        }
        return line.toString();
    }

    private static void append(StringBuilder line, String key, String value) {
        if (value == null || value.isEmpty()) return;
        line.append(' ').append(key).append("=\"").append(clean(value).replace("\"", "'")).append('"');
    }

    /** Control characters (line breaks included) become spaces; the result is at most {@value #MAX_VALUE} characters. */
    static String clean(String value) {
        if (value == null) return "";
        StringBuilder out = new StringBuilder(Math.min(value.length(), MAX_VALUE));
        for (int i = 0; i < value.length() && out.length() < MAX_VALUE; i++) {
            char c = value.charAt(i);
            out.append(Character.isISOControl(c) || c == ' ' || c == ' ' ? ' ' : c);
        }
        return out.toString();
    }
}
