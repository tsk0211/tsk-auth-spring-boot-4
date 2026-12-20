package dev.tsk.auth.adapter.mongo.store;

import dev.tsk.auth.adapter.mongo.entity.MongoSigningKey;
import dev.tsk.auth.core.model.SigningKey;
import dev.tsk.auth.core.port.SigningKeyStore;
import org.springframework.data.domain.Sort;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.data.mongodb.core.query.Update;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Optional;

import static org.springframework.data.mongodb.core.query.Criteria.where;

public class MongoSigningKeyStore implements SigningKeyStore {

    /** Mongo stores dates at millisecond precision; truncate so save() returns what a read would. */
    private static Instant ms(Instant i) {
        return i == null ? null : i.truncatedTo(ChronoUnit.MILLIS);
    }

    private final MongoTemplate mongo;

    public MongoSigningKeyStore(MongoTemplate mongo) {
        this.mongo = mongo;
    }

    @Override
    public SigningKey save(SigningKey key) {
        MongoSigningKey doc = toDocument(key);
        if (doc.getCreatedAt() == null) {
            MongoSigningKey existing = mongo.findById(doc.getKid(), MongoSigningKey.class);
            doc.setCreatedAt(existing != null && existing.getCreatedAt() != null ? existing.getCreatedAt() : Instant.now().truncatedTo(ChronoUnit.MILLIS));
        }
        return toDomain(mongo.save(doc));
    }

    @Override
    public Optional<SigningKey> findActiveByType(String keyType) {
        Query q = Query.query(where("keyType").is(keyType).and("status").is(SigningKey.Status.ACTIVE))
                .with(Sort.by(Sort.Direction.DESC, "createdAt"));
        return Optional.ofNullable(mongo.findOne(q, MongoSigningKey.class)).map(this::toDomain);
    }

    @Override
    public List<SigningKey> findAllByType(String keyType) {
        Query q = Query.query(where("keyType").is(keyType)).with(Sort.by(Sort.Direction.DESC, "createdAt"));
        return mongo.find(q, MongoSigningKey.class).stream().map(this::toDomain).toList();
    }

    @Override
    public Optional<SigningKey> findByKid(String kid) {
        return Optional.ofNullable(mongo.findById(kid, MongoSigningKey.class)).map(this::toDomain);
    }

    @Override
    public void markRetiring(String kid) {
        mongo.updateFirst(Query.query(where("kid").is(kid)),
                Update.update("status", SigningKey.Status.RETIRING), MongoSigningKey.class);
    }

    @Override
    public void deleteByKid(String kid) {
        mongo.remove(Query.query(where("kid").is(kid)), MongoSigningKey.class);
    }

    private SigningKey toDomain(MongoSigningKey d) {
        SigningKey k = new SigningKey();
        k.setKid(d.getKid());
        k.setKeyType(d.getKeyType());
        k.setStatus(d.getStatus());
        k.setAlgorithm(d.getAlgorithm());
        k.setEncryptedKeyMaterial(d.getEncryptedKeyMaterial());
        k.setPublicKeyPem(d.getPublicKeyPem());
        k.setCreatedAt(d.getCreatedAt());
        k.setExpiresAt(d.getExpiresAt());
        return k;
    }

    private MongoSigningKey toDocument(SigningKey k) {
        MongoSigningKey d = new MongoSigningKey();
        d.setKid(k.getKid());
        d.setKeyType(k.getKeyType());
        d.setStatus(k.getStatus());
        d.setAlgorithm(k.getAlgorithm());
        d.setEncryptedKeyMaterial(k.getEncryptedKeyMaterial());
        d.setPublicKeyPem(k.getPublicKeyPem());
        d.setCreatedAt(ms(k.getCreatedAt()));
        d.setExpiresAt(ms(k.getExpiresAt()));
        return d;
    }
}
