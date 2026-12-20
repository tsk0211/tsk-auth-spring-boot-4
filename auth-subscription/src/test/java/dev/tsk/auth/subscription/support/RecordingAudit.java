package dev.tsk.auth.subscription.support;

import dev.tsk.auth.core.audit.AuditTrail;

import java.util.ArrayList;
import java.util.List;

/** An audit trail that keeps each committed entry as text, so tests can check what was recorded. */
public final class RecordingAudit implements AuditTrail {

    public final List<String> committed = new ArrayList<>();

    @Override
    public Entry record(String action) {
        StringBuilder text = new StringBuilder(action);
        return new Entry() {
            @Override public Entry subject(String type, String id) { text.append(" ").append(type).append('=').append(id); return this; }
            @Override public Entry scope(String scopeId) { return this; }
            @Override public Entry change(String field, Object from, Object to) {
                text.append(" ").append(field).append(':').append(from).append("->").append(to); return this; }
            @Override public Entry meta(String key, String value) { text.append(" ").append(key).append('=').append(value); return this; }
            @Override public Entry outcome(String outcome) { return this; }
            @Override public Entry actor(String actorId, String actorType) {
                text.append(" by ").append(actorType).append(':').append(actorId); return this; }
            @Override public void commit() { committed.add(text.toString()); }
        };
    }
}
