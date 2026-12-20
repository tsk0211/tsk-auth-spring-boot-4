package dev.tsk.auth.adapter.mongo.entity;

import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;

/** One saved version of an email template (tsk_auth_email_template). The id is {@code key:version}. */
@Document(collection = "tsk_auth_email_template")
public record MongoEmailTemplate(@Id String id, String templateKey, int version, String status, String subject,
                                 String html, String bodyText, String updatedBy, Instant updatedAt,
                                 String publishedBy, Instant publishedAt) {

    public static String idOf(String key, int version) { return key + ":" + version; }
}
