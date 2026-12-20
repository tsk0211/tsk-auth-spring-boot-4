package dev.tsk.auth.adapter.mongo.compat;

import org.springframework.data.domain.Sort;
import org.springframework.data.mongodb.core.index.Index;
import org.springframework.data.mongodb.core.index.PartialIndexFilter;
import org.springframework.data.mongodb.core.query.Collation;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;

import java.util.Collection;
import java.util.concurrent.TimeUnit;

/** MongoDB itself: case-insensitive collation, partial indexes and TTL indexes. */
public class TskFullMongoCompatibility implements TskMongoCompatibility {

    /** Must be the same on the queries and on the unique index, or the index is not used. */
    public static final Collation CASE_INSENSITIVE = Collation.of("en").strength(Collation.ComparisonLevel.secondary());

    @Override
    public Query equalTo(String field, String value) {
        return Query.query(Criteria.where(field).is(value)).collation(CASE_INSENSITIVE);
    }

    @Override
    public Query in(String field, Collection<String> values) {
        return Query.query(Criteria.where(field).in(values)).collation(CASE_INSENSITIVE);
    }

    @Override
    public Index uniqueIndex(String field) {
        return new Index().on(field, Sort.Direction.ASC).unique().collation(CASE_INSENSITIVE);
    }

    @Override
    public Index skipMissing(Index index, String field) {
        return index.partial(PartialIndexFilter.of(Criteria.where(field).exists(true)));
    }

    @Override
    public Index expiringIndex(String field) {
        return new Index().on(field, Sort.Direction.ASC).expire(0, TimeUnit.SECONDS);
    }

    @Override
    public boolean removesExpiredDocuments() {
        return true;
    }
}
