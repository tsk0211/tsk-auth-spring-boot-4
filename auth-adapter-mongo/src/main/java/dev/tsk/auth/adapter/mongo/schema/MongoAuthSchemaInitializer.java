package dev.tsk.auth.adapter.mongo.schema;

import dev.tsk.auth.adapter.mongo.entity.MongoApiKey;
import dev.tsk.auth.adapter.mongo.entity.MongoFactor;
import dev.tsk.auth.adapter.mongo.entity.MongoLinkedIdentity;
import dev.tsk.auth.adapter.mongo.entity.MongoEmailVerificationToken;
import dev.tsk.auth.adapter.mongo.entity.MongoAuthSession;
import dev.tsk.auth.adapter.mongo.entity.MongoAuthState;
import dev.tsk.auth.adapter.mongo.entity.MongoOAuth2Client;
import dev.tsk.auth.adapter.mongo.entity.MongoPermission;
import dev.tsk.auth.adapter.mongo.entity.MongoPolicy;
import dev.tsk.auth.adapter.mongo.entity.MongoPolicyAudit;
import dev.tsk.auth.adapter.mongo.entity.MongoRelationship;
import dev.tsk.auth.adapter.mongo.entity.MongoRolePermission;
import dev.tsk.auth.adapter.mongo.entity.MongoSigningKey;
import dev.tsk.auth.adapter.mongo.entity.MongoUserCredential;
import dev.tsk.auth.adapter.mongo.store.MongoRolePermissionStore;
import dev.tsk.auth.core.authz.rbac.Permission;
import org.bson.Document;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.domain.Sort;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.index.Index;

import java.time.Instant;
import java.util.Date;
import java.util.List;

/**
 * The Mongo equivalent of auth-adapter-jpa's Flyway migrations: creates the auth-owned indexes and
 * seeds the built-in role/permission vocabulary.
 *
 * Index creation is idempotent (Mongo ignores a createIndex that matches an existing index) but
 * <b>fails loudly</b> if a unique index cannot be built because existing data already violates it
 * (e.g. two users whose emails differ only by case). That is deliberate: silently running without
 * the uniqueness guarantee would let duplicate accounts through.
 *
 * Seeding runs once: a marker document in {@code tsk_auth_meta} records that it happened, so later
 * edits to the built-in roles are never overwritten on restart. The seed itself is idempotent, so
 * two instances racing on first boot converge on the same data.
 */
public class MongoAuthSchemaInitializer {

    private static final Logger log = LoggerFactory.getLogger(MongoAuthSchemaInitializer.class);

    static final String META_COLLECTION = "tsk_auth_meta";
    static final String SEED_MARKER_ID  = "rbac-seed-v1";
    static final String IDENTITY_MARKER_ID = "identity-backfill-v1";

    private final MongoTemplate mongo;
    private final Class<?> userClass;
    private final boolean createIndexes;
    private final boolean seedBuiltInRoles;
    private final dev.tsk.auth.adapter.mongo.compat.TskMongoCompatibility compatibility;

    public MongoAuthSchemaInitializer(MongoTemplate mongo, Class<?> userClass,
                                      boolean createIndexes, boolean seedBuiltInRoles) {
        this(mongo, userClass, createIndexes, seedBuiltInRoles,
                new dev.tsk.auth.adapter.mongo.compat.TskFullMongoCompatibility());
    }

    public MongoAuthSchemaInitializer(MongoTemplate mongo, Class<?> userClass, boolean createIndexes,
                                      boolean seedBuiltInRoles, dev.tsk.auth.adapter.mongo.compat.TskMongoCompatibility compatibility) {
        this.compatibility            = java.util.Objects.requireNonNull(compatibility, "compatibility");
        this.mongo            = mongo;
        this.userClass        = userClass;
        this.createIndexes    = createIndexes;
        this.seedBuiltInRoles = seedBuiltInRoles;
    }

    /** Called by Spring as the bean's init method — see MongoAdapterAutoConfiguration. */
    public void initialize() {
        if (createIndexes) createIndexes();
        else log.warn("[tsk-auth] tsk.auth.adapter.mongo.create-indexes=false — you must create the auth "
                + "indexes yourself (unique email/username/apiKey hash/reset-token hash at minimum).");
        if (seedBuiltInRoles) seedBuiltInRoles();
        backfillIdentities();
    }

    // ── Indexes ───────────────────────────────────────────────────────────────

    private void createIndexes() {
        // Users: unique email/username, case-insensitive where the compatibility strategy allows (see TskMongoCompatibility).
        // username is optional per user, so its unique index is partial — documents without the
        // field are left out instead of colliding on "null".
        var users = mongo.indexOps(mongo.getCollectionName(userClass));
        users.createIndex(compatibility.uniqueIndex("email").named("uq_email"));
        users.createIndex(compatibility.skipMissing(compatibility.uniqueIndex("username"), "username").named("uq_username"));

        var audit = mongo.indexOps(dev.tsk.auth.adapter.mongo.entity.MongoAuditEvent.class);
        audit.createIndex(new Index().on("occurredAt", Sort.Direction.DESC).named("idx_audit_time"));
        audit.createIndex(new Index().on("userId", Sort.Direction.ASC).on("occurredAt", Sort.Direction.DESC).named("idx_audit_user"));
        audit.createIndex(new Index().on("type", Sort.Direction.ASC).on("occurredAt", Sort.Direction.DESC).named("idx_audit_type"));
        audit.createIndex(new Index().on("actorId", Sort.Direction.ASC).on("occurredAt", Sort.Direction.DESC).named("idx_audit_actor"));
        audit.createIndex(new Index().on("subjectType", Sort.Direction.ASC).on("subjectId", Sort.Direction.ASC)
                .on("occurredAt", Sort.Direction.DESC).named("idx_audit_subject"));
        audit.createIndex(new Index().on("scopeId", Sort.Direction.ASC).on("occurredAt", Sort.Direction.DESC).named("idx_audit_scope"));
        audit.createIndex(new Index().on("action", Sort.Direction.ASC).on("occurredAt", Sort.Direction.DESC).named("idx_audit_action"));

        mongo.indexOps(MongoUserCredential.class).createIndex(
                compatibility.skipMissing(new Index().on("resetTokenHash", Sort.Direction.ASC).unique(), "resetTokenHash")
                        .named("uq_reset_token_hash"));

        var emailVerification = mongo.indexOps(MongoEmailVerificationToken.class);
        emailVerification.createIndex(compatibility.skipMissing(new Index().on("tokenHash", Sort.Direction.ASC).unique(), "tokenHash")
                .named("uq_ev_token_hash"));
        emailVerification.createIndex(new Index().on("userId", Sort.Direction.ASC).on("purpose", Sort.Direction.ASC)
                .on("consumedAt", Sort.Direction.ASC).named("idx_ev_user"));
        emailVerification.createIndex(new Index().on("expiresAt", Sort.Direction.ASC).named("idx_ev_expires"));

        var sessions = mongo.indexOps(MongoAuthSession.class);
        sessions.createIndex(new Index().on("userId", Sort.Direction.ASC).named("idx_as_user_id"));
        sessions.createIndex(new Index().on("expiresAt", Sort.Direction.ASC).on("revoked", Sort.Direction.ASC)
                .named("idx_as_expires_revoked"));

        var apiKeys = mongo.indexOps(MongoApiKey.class);
        apiKeys.createIndex(new Index().on("hashedKey", Sort.Direction.ASC).unique().named("uq_ak_hashed_key"));
        apiKeys.createIndex(new Index().on("userId", Sort.Direction.ASC).named("idx_ak_user_id"));

        mongo.indexOps(MongoFactor.class).createIndex(
                new Index().on("userId", Sort.Direction.ASC).named("idx_factor_user_id"));

        // The document id is provider|providerId, so one external account can belong to one user only.
        mongo.indexOps(MongoLinkedIdentity.class).createIndex(
                new Index().on("userId", Sort.Direction.ASC).named("idx_identity_user_id"));

        mongo.indexOps(MongoOAuth2Client.class).createIndex(
                new Index().on("clientId", Sort.Direction.ASC).unique().named("uq_oc_client_id"));

        mongo.indexOps(MongoSigningKey.class).createIndex(
                new Index().on("keyType", Sort.Direction.ASC).on("status", Sort.Direction.ASC).named("idx_ask_type_status"));

        // Expired auth-state documents are purged by Mongo itself (expireAfter 0s = at expiresAt).
        mongo.indexOps(MongoAuthState.class).createIndex(
                compatibility.expiringIndex("expiresAt").named("ttl_auth_state"));

        mongo.indexOps(MongoPermission.class).createIndex(
                new Index().on("resource", Sort.Direction.ASC).on("action", Sort.Direction.ASC).unique().named("uq_permission"));
        mongo.indexOps(MongoRolePermission.class).createIndex(
                new Index().on("role", Sort.Direction.ASC).on("resource", Sort.Direction.ASC)
                        .on("action", Sort.Direction.ASC).unique().named("uq_role_permission"));

        var relationships = mongo.indexOps(MongoRelationship.class);
        relationships.createIndex(new Index().on("subjectType", Sort.Direction.ASC).on("subjectId", Sort.Direction.ASC)
                .on("status", Sort.Direction.ASC).named("idx_tar_subject_status"));
        relationships.createIndex(new Index().on("resourceType", Sort.Direction.ASC).on("resourceId", Sort.Direction.ASC)
                .on("role", Sort.Direction.ASC).named("idx_tar_resource_role"));

        var policies = mongo.indexOps(MongoPolicy.class);
        policies.createIndex(new Index().on("policyKey", Sort.Direction.ASC).on("status", Sort.Direction.ASC)
                .named("idx_tap_policy_key_status"));
        policies.createIndex(new Index().on("policyKey", Sort.Direction.ASC).on("version", Sort.Direction.ASC).unique()
                .named("uq_tap_policy_key_version"));
        policies.createIndex(new Index().on("resource", Sort.Direction.ASC).on("action", Sort.Direction.ASC)
                .on("status", Sort.Direction.ASC).named("idx_tap_permission_status"));

        mongo.indexOps(MongoPolicyAudit.class).createIndex(
                new Index().on("policyKey", Sort.Direction.ASC).named("idx_tapva_policy_key"));
    }

    // ── Built-in role/permission seed (mirrors auth-adapter-jpa V1__init_auth_core.sql) ──

    private void seedBuiltInRoles() {
        if (mongo.getCollection(META_COLLECTION).countDocuments(new Document("_id", SEED_MARKER_ID)) > 0) {
            return;
        }
        var store = new MongoRolePermissionStore(mongo);

        List<Permission> all = List.of(
                p("account", "read"), p("account", "update"), p("account", "delete-self"),
                p("identity", "user-read"), p("identity", "user-create"), p("identity", "user-update"),
                p("identity", "user-disable"), p("identity", "user-delete"),
                p("identity", "admin-create"), p("identity", "admin-disable"), p("identity", "admin-delete"),
                p("identity", "role-assign"),
                p("data", "read"), p("data", "write"), p("data", "delete"),
                p("system", "config"), p("system", "audit"), p("system", "ownership"));

        for (String role : List.of("OWNER", "ADMIN", "USER", "VISITOR")) store.defineRole(role);

        all.forEach(perm -> store.assign("OWNER", perm));
        all.stream()
                .filter(perm -> !perm.equals(p("identity", "admin-delete")) && !perm.equals(p("system", "ownership")))
                .forEach(perm -> store.assign("ADMIN", perm));
        List.of(p("account", "read"), p("account", "update"), p("account", "delete-self"),
                p("data", "read"), p("data", "write")).forEach(perm -> store.assign("USER", perm));
        List.of(p("account", "read"), p("data", "read")).forEach(perm -> store.assign("VISITOR", perm));

        try {
            mongo.getCollection(META_COLLECTION).insertOne(
                    new Document("_id", SEED_MARKER_ID).append("seededAt", Date.from(Instant.now())));
        } catch (com.mongodb.MongoWriteException e) {
            if (e.getError().getCategory() != com.mongodb.ErrorCategory.DUPLICATE_KEY) throw e;
            // another instance finished seeding first — the data is identical
        }
        log.info("[tsk-auth] Seeded built-in roles and permissions into MongoDB.");
    }

    /**
     * Users used to carry one provider/providerId pair on the user document. Those now live in
     * {@code tsk_auth_user_identity}; this copies the old pairs over once (a marker document records that it ran).
     * The old fields are left on the documents: they are no longer read, and apps own their user collection.
     */
    private void backfillIdentities() {
        var meta = mongo.getCollection(META_COLLECTION);
        if (meta.countDocuments(new Document("_id", IDENTITY_MARKER_ID)) > 0) return;

        int copied = 0;
        var legacy = mongo.getCollection(mongo.getCollectionName(userClass))
                .find(new Document("providerId", new Document("$exists", true).append("$ne", null)));
        for (Document user : legacy) {
            String provider = user.getString("provider");
            String providerId = user.getString("providerId");
            Object userId = user.get("_id");
            if (provider == null || providerId == null || userId == null || "local".equals(provider)) continue;
            try {
                mongo.insert(new MongoLinkedIdentity(MongoLinkedIdentity.idOf(provider, providerId), userId.toString(),
                        provider, providerId, Instant.now()));
                copied++;
            } catch (org.springframework.dao.DuplicateKeyException alreadyThere) {
                // an earlier or concurrent run copied it
            }
        }
        try {
            meta.insertOne(new Document("_id", IDENTITY_MARKER_ID).append("ranAt", Date.from(Instant.now())));
        } catch (com.mongodb.MongoWriteException e) {
            if (e.getError().getCategory() != com.mongodb.ErrorCategory.DUPLICATE_KEY) throw e;
        }
        if (copied > 0) log.info("[tsk-auth] Moved {} provider link(s) from user documents to tsk_auth_user_identity.", copied);
    }

    private static Permission p(String resource, String action) {
        return new Permission(resource, action);
    }
}
