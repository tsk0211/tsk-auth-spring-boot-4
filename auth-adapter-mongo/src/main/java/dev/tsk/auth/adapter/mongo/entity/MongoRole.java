package dev.tsk.auth.adapter.mongo.entity;

import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.mapping.Document;

/** A defined role name (tsk_auth_role). The name is the document id, so it is unique by construction. */
@Document(collection = "tsk_auth_role")
public record MongoRole(@Id String name) {}
