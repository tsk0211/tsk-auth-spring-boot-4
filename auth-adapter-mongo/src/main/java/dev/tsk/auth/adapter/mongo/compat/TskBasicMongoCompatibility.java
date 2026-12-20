package dev.tsk.auth.adapter.mongo.compat;

import org.springframework.data.domain.Sort;
import org.springframework.data.mongodb.core.index.Index;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;

import java.util.Collection;
import java.util.regex.Pattern;

/**
 * MongoDB-compatible databases without collations, partial indexes or TTL indexes (for example FerretDB).
 * Case-insensitive matching uses an anchored, quoted pattern ({@code ^\Qvalue\E$}), so characters such as {@code .} or
 * {@code *} in an email match only themselves. Unique indexes are case-sensitive; the application lower-cases emails and
 * checks for an existing email or username before it writes one. Optional fields use sparse indexes, and the stores
 * remove expired auth state themselves.
 */
public class TskBasicMongoCompatibility implements TskMongoCompatibility {

    @Override
    public Query equalTo(String field, String value) {
        return Query.query(Criteria.where(field).regex(pattern(value)));
    }

    @Override
    public Query in(String field, Collection<String> values) {
        return Query.query(new Criteria().orOperator(values.stream()
                .map(v -> Criteria.where(field).regex(pattern(v))).toArray(Criteria[]::new)));
    }

    @Override
    public Index uniqueIndex(String field) {
        return new Index().on(field, Sort.Direction.ASC).unique();
    }

    @Override
    public Index skipMissing(Index index, String field) {
        return index.sparse();
    }

    @Override
    public Index expiringIndex(String field) {
        return new Index().on(field, Sort.Direction.ASC);
    }

    @Override
    public boolean removesExpiredDocuments() {
        return false;
    }

    static Pattern pattern(String value) {
        return Pattern.compile("^" + Pattern.quote(value == null ? "" : value) + "$", Pattern.CASE_INSENSITIVE);
    }
}
