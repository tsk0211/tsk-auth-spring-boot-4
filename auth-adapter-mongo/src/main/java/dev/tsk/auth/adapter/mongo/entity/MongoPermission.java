package dev.tsk.auth.adapter.mongo.entity;

import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.mapping.Document;

/** The (resource, action) permission vocabulary (tsk_auth_permission). Unique on (resource, action). */
@Document(collection = "tsk_auth_permission")
public record MongoPermission(@Id String id, String resource, String action) {}
