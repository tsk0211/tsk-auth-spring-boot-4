package dev.tsk.auth.adapter.mongo.compat;

import org.springframework.data.mongodb.core.index.Index;
import org.springframework.data.mongodb.core.query.Query;

import java.util.Collection;

/**
 * The few MongoDB features the adapter uses that MongoDB-compatible databases do not all support: case-insensitive
 * collations, partial indexes and TTL indexes.
 * <ul>
 *   <li>{@link TskFullMongoCompatibility} (default, {@code full}): all three, as on MongoDB itself.</li>
 *   <li>{@link TskBasicMongoCompatibility} ({@code basic}): none of them, for MongoDB-compatible databases such as
 *       FerretDB. Case-insensitive matching uses an anchored pattern, optional fields use sparse indexes, and expired
 *       auth state is removed by the store instead of by a TTL index.</li>
 * </ul>
 * Pick one with {@code tsk.auth.adapter.mongo.compatibility}, or declare your own bean of this type.
 */
public interface TskMongoCompatibility {

    /** A query for documents whose {@code field} equals {@code value}, ignoring case. */
    Query equalTo(String field, String value);

    /** A query for documents whose {@code field} equals any of {@code values}, ignoring case. */
    Query in(String field, Collection<String> values);

    /** A unique index on {@code field}, case-insensitive where the database supports it. */
    Index uniqueIndex(String field);

    /** Leaves documents without {@code field} out of {@code index}, so an optional unique field does not collide on "missing". */
    Index skipMissing(Index index, String field);

    /** An index on the {@code field} that holds an expiry time; with TTL support the database removes expired documents. */
    Index expiringIndex(String field);

    /** True when {@link #expiringIndex} removes expired documents, so the stores need not remove them themselves. */
    boolean removesExpiredDocuments();
}
