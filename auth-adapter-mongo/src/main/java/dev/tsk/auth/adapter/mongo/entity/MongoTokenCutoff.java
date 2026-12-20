package dev.tsk.auth.adapter.mongo.entity;

import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;

/** A user's token cutoff (tsk_auth_token_cutoff). The user id is the document id: one per user. */
@Document(collection = "tsk_auth_token_cutoff")
public record MongoTokenCutoff(@Id String userId, Instant validAfter) {}
