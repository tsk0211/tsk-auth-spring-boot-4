package dev.tsk.auth.audit.web;

import dev.tsk.auth.core.audit.AuditChange;
import dev.tsk.auth.core.port.AuditEventStore.AuditEntry;

import java.util.TreeMap;

/** The CSV form of an audit export: the header line, one row per entry, and safe cells. */
public final class AuditCsv {

    private AuditCsv() {}

    static final String HEADER = "id,occurredAt,type,action,outcome,actorId,actorType,userId,subjectType,subjectId,"
            + "scopeId,ipAddress,deviceInfo,requestId,sessionId,changes,metadata";

    static String row(AuditEntry e) {
        StringBuilder changes = new StringBuilder();
        for (AuditChange c : e.changes()) {
            if (changes.length() > 0) changes.append("; ");
            changes.append(c.field()).append(": ").append(c.from() == null ? "" : c.from()).append(" -> ").append(c.to() == null ? "" : c.to());
        }
        StringBuilder meta = new StringBuilder();
        new TreeMap<>(e.metadata()).forEach((k, v) -> {
            if (meta.length() > 0) meta.append("; ");
            meta.append(k).append('=').append(v);
        });
        return String.join(",", cell(e.id()), cell(e.occurredAt().toString()), cell(e.type()), cell(e.action()), cell(e.outcome()),
                cell(e.actorId()), cell(e.actorType()), cell(e.userId()), cell(e.subjectType()), cell(e.subjectId()),
                cell(e.scopeId()), cell(e.ipAddress()), cell(e.deviceInfo()), cell(e.requestId()), cell(e.sessionId()),
                cell(changes.toString()), cell(meta.toString()));
    }

    /**
     * One CSV cell. A value starting with {@code = + - @} (or a tab or CR) would be run as a formula by a spreadsheet, and these
     * values come from requests, so such a cell is prefixed with a quote that the spreadsheet shows as nothing.
     */
    public static String cell(String value) {
        if (value == null) return "";
        String v = value;
        if (!v.isEmpty() && "=+-@\t\r".indexOf(v.charAt(0)) >= 0) v = "'" + v;
        if (v.indexOf(',') >= 0 || v.indexOf('"') >= 0 || v.indexOf('\n') >= 0 || v.indexOf('\r') >= 0) {
            v = '"' + v.replace("\"", "\"\"") + '"';
        }
        return v;
    }
}
