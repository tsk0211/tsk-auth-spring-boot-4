package dev.tsk.auth.core.audit;

/**
 * Records something an application did, for the audit trail: who (the signed-in caller, filled in for you), what, to which
 * thing, in which scope, and from what to what. Recording is asynchronous: it hands the entry to a queue and returns, and
 * a background thread writes it, so it adds microseconds to the request, not a database round trip.
 *
 * <pre>{@code
 * audit.record("workspace.rename").subject("workspace", id).scope(id).change("name", oldName, newName).commit();
 * audit.record("member.remove").subject("user", memberId).scope(projectId).meta("reason", "left the company").commit();
 * }</pre>
 *
 * Inject it as a bean. The entries are read by administrators at {@code GET /admin/audit} (filter by {@code action},
 * {@code subjectType}, {@code subjectId}, {@code scopeId}, {@code actorId}) and exported at {@code GET /admin/audit/export}.
 */
public interface AuditTrail {

    /** Starts an entry for {@code action}, a stable dotted name such as {@code workspace.rename}. Nothing is written until {@link Entry#commit()}. */
    Entry record(String action);

    interface Entry {
        /** The thing the action was done to. */
        Entry subject(String type, String id);

        /** The workspace, project or other scope it happened in. */
        Entry scope(String scopeId);

        /** A field that changed; call once per field. {@code from} or {@code to} may be {@code null}. */
        Entry change(String field, Object from, Object to);

        /** Extra detail that is neither a subject nor a change. */
        Entry meta(String key, String value);

        /** Marks the attempt as refused ({@code DENIED}) or as not carried out ({@code FAILED}); the default is {@code SUCCESS}. */
        Entry outcome(String outcome);

        /** Overrides who did it; by default the signed-in caller. */
        Entry actor(String actorId, String actorType);

        /** Queues the entry. Never throws, and never waits for the store. */
        void commit();
    }
}
