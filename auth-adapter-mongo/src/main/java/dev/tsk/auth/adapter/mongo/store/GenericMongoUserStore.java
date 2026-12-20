package dev.tsk.auth.adapter.mongo.store;

import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.PageResult;
import dev.tsk.auth.core.id.IdAssigner;
import dev.tsk.auth.core.port.UserStore;
import org.springframework.data.domain.Sort;
import org.springframework.data.mongodb.core.MongoTemplate;
import dev.tsk.auth.adapter.mongo.compat.TskFullMongoCompatibility;
import dev.tsk.auth.adapter.mongo.compat.TskMongoCompatibility;
import org.springframework.data.mongodb.core.query.Collation;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;

import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

import static org.springframework.data.mongodb.core.query.Criteria.where;

/**
 * UserStore backed by MongoTemplate. Works with any BaseUser subclass — no code required in the
 * consuming app beyond (optionally) a {@code @Document} annotation on its class.
 *
 * The class is configured via tsk.auth.adapter.mongo.user-entity-class (default TskMongoUser).
 *
 * Email/username matching is case-insensitive, like the JPA adapter's LOWER(...) comparisons — done
 * here with a strength-2 collation rather than LOWER(), so the same collation on the unique
 * indexes (see MongoAuthSchemaInitializer) makes "A@x.com" and "a@x.com" collide at the database.
 * Queries must use the same collation for the index to be used.
 */
public class GenericMongoUserStore implements UserStore {

    /** Must compatibility the collation of the unique email/username indexes. */
    public static final Collation CASE_INSENSITIVE = TskFullMongoCompatibility.CASE_INSENSITIVE;

    private final MongoTemplate mongo;
    private final Class<? extends BaseUser> entityClass;
    private final String collection;
    private final IdAssigner ids;
    private final TskMongoCompatibility compatibility;

    public GenericMongoUserStore(MongoTemplate mongo, Class<? extends BaseUser> entityClass,
                                 IdAssigner ids) {
        this(mongo, entityClass, ids, new TskFullMongoCompatibility());
    }

    public GenericMongoUserStore(MongoTemplate mongo, Class<? extends BaseUser> entityClass,
                                 IdAssigner ids, TskMongoCompatibility compatibility) {
        this.compatibility       = java.util.Objects.requireNonNull(compatibility, "compatibility");
        this.mongo       = mongo;
        this.entityClass = entityClass;
        // Resolved once so reads and writes always hit the same collection, whether or not the
        // consuming app's class carries @Document.
        this.collection  = mongo.getCollectionName(entityClass);
        this.ids = ids;
    }

    @Override
    public Optional<BaseUser> findById(String id) {
        return Optional.ofNullable(mongo.findById(id, entityClass, collection));
    }

    @Override
    public Optional<BaseUser> findByEmail(String email) {
        return findOneCaseInsensitive("email", email);
    }

    @Override
    public Optional<BaseUser> findByUsername(String username) {
        return findOneCaseInsensitive("username", username);
    }

    @Override
    public BaseUser save(BaseUser user) {
        if (user.getId() == null) {
            ids.assign(user);
            return mongo.insert(user, collection);
        }
        return mongo.save(user, collection);
    }

    @Override
    public BaseUser create(BaseUser user) {
        ids.assign(user);          // keeps an id the caller already assigned
        return mongo.insert(user, collection);   // DuplicateKeyException instead of an overwrite
    }

    @Override
    public boolean existsByEmail(String email) {
        return mongo.exists(caseInsensitive("email", email), entityClass, collection);
    }

    @Override
    public boolean existsByUsername(String username) {
        return mongo.exists(caseInsensitive("username", username), entityClass, collection);
    }

    @Override
    public Set<String> findExistingUsernames(Collection<String> usernames) {
        if (usernames == null || usernames.isEmpty()) return Set.of();
        Query q = compatibility.in("username", usernames);
        q.fields().include("username");
        Set<String> found = new HashSet<>();
        for (BaseUser u : mongo.find(q, entityClass, collection)) {
            if (u.getUsername() != null) found.add(u.getUsername().toLowerCase(java.util.Locale.ROOT));
        }
        return found;
    }

    @Override
    public void deleteById(String id) {
        mongo.remove(Query.query(where("id").is(id)), entityClass, collection);
    }

    @Override
    public PageResult<BaseUser> findAll(int page, int size, String query) {
        int safePage = Math.max(0, page);
        int safeSize = size <= 0 ? 20 : size;

        Criteria filter = new Criteria();
        if (query != null && !query.isBlank()) {
            // Substring, case-insensitive — the same semantics as the JPA adapter's LIKE '%q%'.
            String regex = Pattern.quote(query.trim());
            filter = new Criteria().orOperator(
                    where("email").regex(regex, "i"),
                    where("username").regex(regex, "i"));
        }

        long total = mongo.count(Query.query(filter), entityClass, collection);
        List<? extends BaseUser> items = mongo.find(
                Query.query(filter)
                        .with(Sort.by(Sort.Direction.DESC, "createdAt"))
                        .skip((long) safePage * safeSize)
                        .limit(safeSize),
                entityClass, collection);
        return new PageResult<>(List.copyOf(items), safePage, safeSize, total);
    }

    private Optional<BaseUser> findOneCaseInsensitive(String field, String value) {
        return Optional.ofNullable(mongo.findOne(caseInsensitive(field, value), entityClass, collection));
    }

    private Query caseInsensitive(String field, String value) {
        return compatibility.equalTo(field, value);
    }
}
