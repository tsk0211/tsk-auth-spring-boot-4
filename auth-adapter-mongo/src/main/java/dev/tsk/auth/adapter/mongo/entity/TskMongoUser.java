package dev.tsk.auth.adapter.mongo.entity;

import dev.tsk.auth.core.model.BaseUser;
import org.springframework.data.mongodb.core.mapping.Document;

/**
 * Minimal user document used when the consuming app has not provided its own.
 * Stored in the "tsk_auth_users" collection to avoid conflicts with the app's own users collection.
 *
 * For apps that need custom user fields, extend BaseUser with your own @Document class and set
 * tsk.auth.adapter.mongo.user-entity-class to its FQCN. (BaseUser is a plain POJO — Spring Data
 * maps it as-is, so unlike JPA there is no Mongo-specific base class to extend.)
 */
@Document(collection = "tsk_auth_users")
public class TskMongoUser extends BaseUser {
    // No extra fields — use this only for standalone auth-only deployments.
}
