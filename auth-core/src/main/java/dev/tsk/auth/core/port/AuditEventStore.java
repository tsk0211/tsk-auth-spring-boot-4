package dev.tsk.auth.core.port;

import dev.tsk.auth.core.audit.AuditChange;
import dev.tsk.auth.core.model.PageResult;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * The durable audit trail: every auth event and every application action, written once and never changed. Append-only by
 * design (there is no update here); keeping it for a given time is the operator's job, or the retention job of the audit module
 * (which archives a month and then calls {@link #purgeRange}).
 *
 * <p>Implementations: a JDBC table (any JPA application, {@code tsk_auth_audit_event}) and a Mongo collection. Without one the
 * events are still written to the {@code tsk.auth.audit} log.
 */
public interface AuditEventStore {

    /** The {@link AuditEntry#type()} of an entry that is an application action rather than a library event. */
    String ACTION_TYPE = "ACTION";

    /** Appends one entry. Must not throw for an ordinary failure of the store: the caller logs it and carries on. */
    void record(AuditEntry entry);

    /** Appends several entries, in one round trip where the store can. The default appends them one by one. */
    default void recordAll(List<AuditEntry> entries) {
        for (AuditEntry entry : entries) record(entry);
    }

    /** Entries newest first, narrowed by whichever fields of {@code query} are set. */
    PageResult<AuditEntry> find(AuditQuery query);

    /**
     * Up to {@code limit} entries, newest first, strictly older than the one at ({@code afterTime}, {@code afterId}); the
     * first call passes {@code null} for both. Walking a long trail this way costs the same at every depth, which paging
     * with an offset does not (used by the export).
     */
    List<AuditEntry> findAfter(AuditQuery query, Instant afterTime, String afterId, int limit);

    /**
     * Removes the entries with {@code from <= occurredAt < toExclusive} and says how many. Only the retention job calls this, after the
     * month has been archived (or the operator chose not to keep it). Optional: a store that must not delete says so.
     */
    default long purgeRange(Instant from, Instant toExclusive) {
        throw new UnsupportedOperationException("This audit store cannot purge");
    }

    /** When the oldest entry happened, or empty when there are none (or the store cannot say). */
    default java.util.Optional<Instant> oldestOccurredAt() {
        return java.util.Optional.empty();
    }

    /**
     * One entry. {@code userId} is the account the event is about (the target of an admin action); {@code actorId} is who did
     * it. For something a person did to their own account the two are the same.
     *
     * @param outcome {@code SUCCESS}, {@code DENIED} (refused for lack of permission) or {@code FAILED}
     */
    record AuditEntry(String id, Instant occurredAt, String type, String severity, String userId, String provider,
                      String ipAddress, String deviceInfo, boolean success, Map<String, String> metadata,
                      String actorId, String actorType, String action, String subjectType, String subjectId,
                      String scopeId, String outcome, String requestId, String sessionId, List<AuditChange> changes) {

        public AuditEntry {
            metadata = metadata == null ? Map.of() : metadata;
            changes = changes == null ? List.of() : changes;
        }

        /** An entry without the who/what-to-which detail (what the trail held before it had any). */
        public AuditEntry(String id, Instant occurredAt, String type, String severity, String userId, String provider,
                          String ipAddress, String deviceInfo, boolean success, Map<String, String> metadata) {
            this(id, occurredAt, type, severity, userId, provider, ipAddress, deviceInfo, success, metadata,
                    null, null, null, null, null, null, success ? "SUCCESS" : "FAILED", null, null, List.of());
        }

        public AuditEntry withId(String newId) {
            return new AuditEntry(newId, occurredAt, type, severity, userId, provider, ipAddress, deviceInfo, success, metadata,
                    actorId, actorType, action, subjectType, subjectId, scopeId, outcome, requestId, sessionId, changes);
        }
    }

    /**
     * Every field is optional; {@code size} is capped by the caller. {@code involving} matches an entry where that account is
     * the actor, the account it is about, or the subject: "everything this person did or had done to them".
     */
    record AuditQuery(String type, String userId, String actorId, String involving, String subjectType, String subjectId,
                      String scopeId, String action, String outcome, Instant from, Instant to, int page, int size) {

        public AuditQuery(String type, String userId, Instant from, Instant to, int page, int size) {
            this(type, userId, null, null, null, null, null, null, null, from, to, page, size);
        }
    }
}
