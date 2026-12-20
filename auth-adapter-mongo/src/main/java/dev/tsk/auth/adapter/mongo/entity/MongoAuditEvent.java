package dev.tsk.auth.adapter.mongo.entity;

import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/** One audit entry (tsk_auth_audit_event): appended, never updated. */
@Document(collection = "tsk_auth_audit_event")
public record MongoAuditEvent(@Id String id, Instant occurredAt, String type, String severity, String userId, String provider,
                              String ipAddress, String deviceInfo, boolean success, Map<String, String> metadata,
                              String actorId, String actorType, String action, String subjectType, String subjectId,
                              String scopeId, String outcome, String requestId, String sessionId, List<Change> changes) {

    /** One field that changed. */
    public record Change(String field, String from, String to) {}
}
