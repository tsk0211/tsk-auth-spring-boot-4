package dev.tsk.auth.adapter.mongo.entity;

import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;

/**
 * An external account attached to a user (tsk_auth_user_identity). The document id is {@code provider|providerId}, so
 * the external account can belong to one user only and Mongo's own duplicate-key check is the race guard.
 */
@Document(collection = "tsk_auth_user_identity")
public record MongoLinkedIdentity(@Id String id, String userId, String provider, String providerId, Instant linkedAt) {

    public static String idOf(String provider, String providerId) {
        return provider + "|" + providerId;
    }
}
