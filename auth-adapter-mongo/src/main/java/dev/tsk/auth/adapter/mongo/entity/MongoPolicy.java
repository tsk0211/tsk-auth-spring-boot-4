package dev.tsk.auth.adapter.mongo.entity;

import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;

/** ABAC policy row (tsk_auth_policy): one condition expression, versioned, with a status lifecycle. */
@Document(collection = "tsk_auth_policy")
public record MongoPolicy(
        @Id String id,
        String policyKey,
        int version,
        String status,
        String resource,
        String action,
        String role,
        String conditionExpr,
        Instant createdAt,
        Instant activatedAt,
        String activatedBy) {}
