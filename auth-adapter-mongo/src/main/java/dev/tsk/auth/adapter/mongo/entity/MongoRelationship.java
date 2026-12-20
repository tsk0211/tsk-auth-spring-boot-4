package dev.tsk.auth.adapter.mongo.entity;

import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;

/** ReBAC assignment (tsk_auth_relationship): subject -> role -> resource, ALLOW/DENY, ACTIVE/REVOKED. */
@Document(collection = "tsk_auth_relationship")
public record MongoRelationship(
        @Id String id,
        String subjectType,
        String subjectId,
        String resourceType,
        String resourceId,
        String role,
        Instant grantedAt,
        String grantedBy,
        String effect,
        String status) {}
