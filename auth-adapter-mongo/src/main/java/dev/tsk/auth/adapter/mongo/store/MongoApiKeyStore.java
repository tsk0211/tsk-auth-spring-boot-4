package dev.tsk.auth.adapter.mongo.store;

import dev.tsk.auth.adapter.mongo.entity.MongoApiKey;
import dev.tsk.auth.core.model.ApiKey;
import dev.tsk.auth.core.port.ApiKeyStore;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.data.mongodb.core.query.Update;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.springframework.data.mongodb.core.query.Criteria.where;

public class MongoApiKeyStore implements ApiKeyStore {

    /** Shared id assigner; Spring replaces the default with the configured bean. */
    private dev.tsk.auth.core.id.IdAssigner ids = dev.tsk.auth.core.id.IdAssigner.withDefaults();

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setIds(dev.tsk.auth.core.id.IdAssigner ids) { this.ids = ids; }


    /** Mongo stores dates at millisecond precision; truncate so save() returns what a read would. */
    private static Instant ms(Instant i) {
        return i == null ? null : i.truncatedTo(ChronoUnit.MILLIS);
    }

    private final MongoTemplate mongo;

    public MongoApiKeyStore(MongoTemplate mongo) {
        this.mongo = mongo;
    }

    @Override
    public ApiKey save(ApiKey key) {
        MongoApiKey doc = toDocument(key);
        if (doc.getId() == null) doc.setId(ids.generate(dev.tsk.auth.core.model.ApiKey.class));
        // createdAt is write-once; revoke() is a read-mutate-save, so it must survive the re-save.
        MongoApiKey existing = mongo.findById(doc.getId(), MongoApiKey.class);
        doc.setCreatedAt(existing != null && existing.getCreatedAt() != null ? existing.getCreatedAt()
                : key.getCreatedAt() != null ? key.getCreatedAt().truncatedTo(ChronoUnit.MILLIS) : Instant.now().truncatedTo(ChronoUnit.MILLIS));
        return toDomain(mongo.save(doc));
    }

    @Override
    public ApiKey create(ApiKey key) {
        MongoApiKey doc = toDocument(key);
        if (doc.getId() == null) doc.setId(ids.generate(dev.tsk.auth.core.model.ApiKey.class));
        doc.setCreatedAt(key.getCreatedAt() != null ? key.getCreatedAt().truncatedTo(ChronoUnit.MILLIS)
                : Instant.now().truncatedTo(ChronoUnit.MILLIS));
        return toDomain(mongo.insert(doc));
    }

    @Override
    public Optional<ApiKey> findByHashedKey(String hashedKey) {
        if (hashedKey == null) return Optional.empty();
        return Optional.ofNullable(mongo.findOne(Query.query(where("hashedKey").is(hashedKey)), MongoApiKey.class))
                .map(this::toDomain);
    }

    @Override
    public List<ApiKey> findByUserId(String userId) {
        return mongo.find(Query.query(where("userId").is(userId)), MongoApiKey.class)
                .stream().map(this::toDomain).toList();
    }

    @Override
    public Optional<ApiKey> findById(String id) {
        return Optional.ofNullable(mongo.findById(id, MongoApiKey.class)).map(this::toDomain);
    }

    @Override
    public void deleteById(String id) {
        mongo.remove(Query.query(where("id").is(id)), MongoApiKey.class);
    }

    @Override
    public void touchLastUsedAt(String id, Instant lastUsedAt) {
        // BUG-10: update only lastUsedAt — never touch revoked/scopes, so a concurrent revoke() survives.
        mongo.updateFirst(Query.query(where("id").is(id)),
                Update.update("lastUsedAt", lastUsedAt), MongoApiKey.class);
    }

    private ApiKey toDomain(MongoApiKey d) {
        ApiKey k = new ApiKey();
        k.setId(d.getId());
        k.setUserId(d.getUserId());
        k.setName(d.getName());
        k.setDisplayPrefix(d.getDisplayPrefix());
        k.setHashedKey(d.getHashedKey());
        k.setScopes(d.getScopes());
        k.setExpiresAt(d.getExpiresAt());
        k.setLastUsedAt(d.getLastUsedAt());
        k.setCreatedAt(d.getCreatedAt());
        k.setRevoked(d.isRevoked());
        return k;
    }

    private MongoApiKey toDocument(ApiKey k) {
        MongoApiKey d = new MongoApiKey();
        d.setId(k.getId());
        d.setUserId(k.getUserId());
        d.setName(k.getName());
        d.setDisplayPrefix(k.getDisplayPrefix());
        d.setHashedKey(k.getHashedKey());
        d.setScopes(k.getScopes());
        d.setExpiresAt(ms(k.getExpiresAt()));
        d.setLastUsedAt(ms(k.getLastUsedAt()));
        d.setRevoked(k.isRevoked());
        return d;
    }
}
