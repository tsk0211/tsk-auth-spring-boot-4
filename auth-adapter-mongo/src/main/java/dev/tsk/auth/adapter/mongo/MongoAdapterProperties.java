package dev.tsk.auth.adapter.mongo;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Configuration for the Mongo adapter.
 *
 *   tsk.auth.adapter.mongo:
 *     create-indexes: true               # create auth-owned indexes at startup
 *     seed-built-in-roles: true          # seed OWNER/ADMIN/USER/VISITOR on first boot
 *     compatibility: full                # or basic, for MongoDB-compatible databases (see TskMongoCompatibility)
 */
@ConfigurationProperties(prefix = "tsk.auth.adapter.mongo")
public class MongoAdapterProperties {

    /**
     * Creates the auth-owned indexes at startup (the Mongo equivalent of the Flyway migrations).
     * Several are correctness-critical — unique email/username, unique API-key hash, unique
     * reset-token hash — so turn this off only if you create the same indexes yourself.
     */
    private boolean createIndexes = true;

    /**
     * Seeds the built-in roles/permissions (what the JPA adapter's V1 migration inserts) the first
     * time the app boots against an empty database. Seeding happens once; later edits to roles
     * are never overwritten.
     */
    private boolean seedBuiltInRoles = true;

    /** Which MongoDB features the adapter relies on; see {@code TskMongoCompatibility}. */
    public enum Compatibility {
        /** MongoDB itself: case-insensitive collations, partial indexes and TTL indexes. */
        FULL,
        /** MongoDB-compatible databases without those features (for example FerretDB). */
        BASIC
    }

    /** {@code full} (default) or {@code basic}. */
    private Compatibility compatibility = Compatibility.FULL;

    public boolean isCreateIndexes() { return createIndexes; }
    public void setCreateIndexes(boolean createIndexes) { this.createIndexes = createIndexes; }

    public boolean isSeedBuiltInRoles() { return seedBuiltInRoles; }
    public void setSeedBuiltInRoles(boolean seedBuiltInRoles) { this.seedBuiltInRoles = seedBuiltInRoles; }

    public Compatibility getCompatibility() { return compatibility; }
    public void setCompatibility(Compatibility compatibility) { this.compatibility = compatibility; }
}
