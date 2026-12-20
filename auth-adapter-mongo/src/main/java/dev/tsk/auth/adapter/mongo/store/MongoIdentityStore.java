package dev.tsk.auth.adapter.mongo.store;

import dev.tsk.auth.adapter.mongo.entity.MongoLinkedIdentity;
import dev.tsk.auth.core.model.LinkedIdentity;
import dev.tsk.auth.core.port.IdentityStore;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.data.domain.Sort;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.query.Query;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Optional;

import static org.springframework.data.mongodb.core.query.Criteria.where;

public class MongoIdentityStore implements IdentityStore {

    private final MongoTemplate mongo;

    public MongoIdentityStore(MongoTemplate mongo) {
        this.mongo = mongo;
    }

    @Override
    public Optional<String> findUserId(String provider, String providerId) {
        return Optional.ofNullable(mongo.findById(MongoLinkedIdentity.idOf(provider, providerId), MongoLinkedIdentity.class))
                .map(MongoLinkedIdentity::userId);
    }

    @Override
    public List<LinkedIdentity> findByUserId(String userId) {
        Query q = Query.query(where("userId").is(userId)).with(Sort.by("linkedAt").ascending());
        return mongo.find(q, MongoLinkedIdentity.class).stream().map(MongoIdentityStore::toDomain).toList();
    }

    @Override
    public LinkedIdentity link(String userId, String provider, String providerId) {
        String id = MongoLinkedIdentity.idOf(provider, providerId);
        MongoLinkedIdentity existing = mongo.findById(id, MongoLinkedIdentity.class);
        if (existing != null) return sameUserOrConflict(existing, userId);
        try {
            // insert, not save: save would silently take the account over from whoever linked it first
            return toDomain(mongo.insert(new MongoLinkedIdentity(id, userId, provider, providerId,
                    Instant.now().truncatedTo(ChronoUnit.MILLIS))));
        } catch (DuplicateKeyException raced) {
            MongoLinkedIdentity winner = mongo.findById(id, MongoLinkedIdentity.class);
            if (winner == null) throw raced;
            return sameUserOrConflict(winner, userId);
        }
    }

    @Override
    public void deleteByUserId(String userId) {
        mongo.remove(Query.query(where("userId").is(userId)), MongoLinkedIdentity.class);
    }

    private static LinkedIdentity sameUserOrConflict(MongoLinkedIdentity found, String userId) {
        if (!found.userId().equals(userId)) throw new IdentityConflictException(found.provider(), found.providerId());
        return toDomain(found);
    }

    private static LinkedIdentity toDomain(MongoLinkedIdentity d) {
        return new LinkedIdentity(d.userId(), d.provider(), d.providerId(), d.linkedAt());
    }
}
