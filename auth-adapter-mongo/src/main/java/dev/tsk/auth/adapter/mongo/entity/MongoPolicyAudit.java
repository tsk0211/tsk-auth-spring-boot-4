package dev.tsk.auth.adapter.mongo.entity;

import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;

/** One policy lifecycle transition (tsk_auth_policy_version_audit). */
@Document(collection = "tsk_auth_policy_version_audit")
public record MongoPolicyAudit(
        @Id String id,
        String policyId,
        String policyKey,
        String fromStatus,
        String toStatus,
        Instant changedAt,
        String changedBy) {}
