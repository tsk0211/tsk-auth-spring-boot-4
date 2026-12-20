package dev.tsk.auth.adapter.mongo.store;

import dev.tsk.auth.adapter.mongo.entity.MongoEmailVerificationToken;
import dev.tsk.auth.core.model.EmailVerificationToken;
import dev.tsk.auth.core.port.EmailVerificationStore;
import org.springframework.data.domain.Sort;
import org.springframework.data.mongodb.core.FindAndModifyOptions;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.data.mongodb.core.query.Update;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Optional;

import static org.springframework.data.mongodb.core.query.Criteria.where;

/**
 * Mongo counterpart of JpaEmailVerificationStore. The two security-critical calls are single atomic
 * operations: {@link #markUsed} is a conditional update whose modified-count says whether this caller
 * won, {@link #incrementAttempts} a findAndModify with {@code $inc}.
 */
public class MongoEmailVerificationStore implements EmailVerificationStore {

    private final MongoTemplate mongo;

    public MongoEmailVerificationStore(MongoTemplate mongo) {
        this.mongo = mongo;
    }

    @Override
    public EmailVerificationToken save(EmailVerificationToken token) {
        return toDomain(mongo.save(toDocument(token)));
    }

    @Override
    public EmailVerificationToken create(EmailVerificationToken token) {
        return toDomain(mongo.insert(toDocument(token)));
    }

    @Override
    public Optional<EmailVerificationToken> findByTokenHash(String tokenHash) {
        if (tokenHash == null) return Optional.empty();
        return Optional.ofNullable(
                mongo.findOne(Query.query(where("tokenHash").is(tokenHash)), MongoEmailVerificationToken.class))
                .map(this::toDomain);
    }

    @Override
    public Optional<EmailVerificationToken> findActiveByUserId(String userId) {
        Query q = Query.query(where("userId").is(userId)
                .and("purpose").is(EmailVerificationToken.PURPOSE_EMAIL_VERIFICATION)
                .and("consumedAt").is(null))
                .with(Sort.by(Sort.Direction.DESC, "createdAt"));
        return Optional.ofNullable(mongo.findOne(q, MongoEmailVerificationToken.class)).map(this::toDomain);
    }

    @Override
    public void invalidateForUser(String userId) {
        mongo.updateMulti(
                Query.query(where("userId").is(userId)
                        .and("purpose").is(EmailVerificationToken.PURPOSE_EMAIL_VERIFICATION)
                        .and("consumedAt").is(null)),
                Update.update("consumedAt", now()), MongoEmailVerificationToken.class);
    }

    @Override
    public int incrementAttempts(String id) {
        MongoEmailVerificationToken updated = mongo.findAndModify(
                Query.query(where("id").is(id)), new Update().inc("attempts", 1),
                FindAndModifyOptions.options().returnNew(true), MongoEmailVerificationToken.class);
        return updated == null ? Integer.MAX_VALUE : updated.getAttempts(); // token vanished: treat as burned
    }

    @Override
    public boolean markUsed(String id) {
        return mongo.updateFirst(
                Query.query(where("id").is(id).and("consumedAt").is(null)),
                Update.update("consumedAt", now()), MongoEmailVerificationToken.class).getModifiedCount() == 1;
    }

    @Override
    public int deleteExpiredBefore(Instant cutoff) {
        Query q = Query.query(where("expiresAt").lt(cutoff)
                .andOperator(new Criteria().orOperator(where("codeExpiresAt").is(null), where("codeExpiresAt").lt(cutoff))));
        return (int) mongo.remove(q, MongoEmailVerificationToken.class).getDeletedCount();
    }

    private static Instant now() {
        return Instant.now().truncatedTo(ChronoUnit.MILLIS);
    }

    private static Instant ms(Instant i) {
        return i == null ? null : i.truncatedTo(ChronoUnit.MILLIS);
    }

    private EmailVerificationToken toDomain(MongoEmailVerificationToken d) {
        EmailVerificationToken t = new EmailVerificationToken();
        t.setId(d.getId());
        t.setUserId(d.getUserId());
        t.setEmail(d.getEmail());
        t.setPurpose(d.getPurpose());
        t.setTokenHash(d.getTokenHash());
        t.setCodeHash(d.getCodeHash());
        t.setCreatedAt(d.getCreatedAt());
        t.setExpiresAt(d.getExpiresAt());
        t.setCodeExpiresAt(d.getCodeExpiresAt());
        t.setAttempts(d.getAttempts());
        t.setConsumedAt(d.getConsumedAt());
        return t;
    }

    private MongoEmailVerificationToken toDocument(EmailVerificationToken t) {
        MongoEmailVerificationToken d = new MongoEmailVerificationToken();
        d.setId(t.getId());
        d.setUserId(t.getUserId());
        d.setEmail(t.getEmail());
        d.setPurpose(t.getPurpose());
        d.setTokenHash(t.getTokenHash());
        d.setCodeHash(t.getCodeHash());
        d.setCreatedAt(t.getCreatedAt() != null ? ms(t.getCreatedAt()) : now());
        d.setExpiresAt(ms(t.getExpiresAt()));
        d.setCodeExpiresAt(ms(t.getCodeExpiresAt()));
        d.setAttempts(t.getAttempts());
        d.setConsumedAt(ms(t.getConsumedAt()));
        return d;
    }
}
