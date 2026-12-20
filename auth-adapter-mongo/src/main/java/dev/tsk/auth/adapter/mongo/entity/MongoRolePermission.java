package dev.tsk.auth.adapter.mongo.entity;

import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.mapping.Document;

/** Which permissions a role grants (tsk_auth_role_permission). Unique on (role, resource, action). */
@Document(collection = "tsk_auth_role_permission")
public record MongoRolePermission(@Id String id, String role, String resource, String action) {}
