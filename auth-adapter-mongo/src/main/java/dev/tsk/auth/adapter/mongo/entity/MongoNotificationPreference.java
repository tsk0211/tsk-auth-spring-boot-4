package dev.tsk.auth.adapter.mongo.entity;

import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;

/** A user's notification settings (tsk_auth_notification_preference). The user id is the document id: one per user. */
@Document(collection = "tsk_auth_notification_preference")
public record MongoNotificationPreference(@Id String userId, String emailMinSeverity, Instant updatedAt) {}
