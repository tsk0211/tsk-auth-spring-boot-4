package dev.tsk.auth.adapter.mongo.store;

import dev.tsk.auth.adapter.mongo.entity.MongoUserCredential;
import dev.tsk.auth.core.model.UserCredential;
import dev.tsk.auth.core.port.CredentialStore;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.data.mongodb.core.query.Update;
import org.springframework.data.mongodb.core.query.Criteria;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Optional;

import static org.springframework.data.mongodb.core.query.Criteria.where;

public class MongoCredentialStore implements CredentialStore {

    /** Mongo stores dates at millisecond precision; truncate so save() returns what a read would. */
    private static Instant ms(Instant i) {
        return i == null ? null : i.truncatedTo(ChronoUnit.MILLIS);
    }

    private final MongoTemplate mongo;

    public MongoCredentialStore(MongoTemplate mongo) {
        this.mongo = mongo;
    }

    @Override
    public Optional<UserCredential> findByUserId(String userId) {
        return Optional.ofNullable(mongo.findById(userId, MongoUserCredential.class)).map(this::toDomain);
    }

    @Override
    public Optional<UserCredential> findByResetTokenHash(String tokenHash) {
        if (tokenHash == null) return Optional.empty();
        return Optional.ofNullable(
                mongo.findOne(Query.query(where("resetTokenHash").is(tokenHash)), MongoUserCredential.class))
                .map(this::toDomain);
    }

    @Override
    public UserCredential save(UserCredential credential) {
        MongoUserCredential doc = toDocument(credential);
        doc.setUpdatedAt(Instant.now().truncatedTo(ChronoUnit.MILLIS));
        // A whole-document save must never move the TOTP replay marker backwards: the caller may hold a
        // credential read before a concurrent login advanced it. Keep whichever step is newer.
        MongoUserCredential stored = mongo.findById(credential.getUserId(), MongoUserCredential.class);
        doc.setLastUsedTotpStep(newer(stored == null ? null : stored.getLastUsedTotpStep(), credential.getLastUsedTotpStep()));
        return toDomain(mongo.save(doc));
    }

    /** One conditional update that matches only a pending, unexpired token, so exactly one racer wins. */
    @Override
    public boolean consumeResetToken(String tokenHash, Instant now) {
        if (tokenHash == null || now == null) return false;
        Query q = Query.query(new Criteria().andOperator(
                where("resetTokenHash").is(tokenHash),
                where("resetTokenUsed").is(false),
                where("resetTokenExpiresAt").gt(ms(now))));
        Update clear = new Update().unset("resetTokenHash").unset("resetTokenExpiresAt").set("resetTokenUsed", false);
        return mongo.updateFirst(q, clear, MongoUserCredential.class).getModifiedCount() == 1;
    }

    /** Single conditional update — matches only while the stored step is absent or older, so exactly one racer wins. */
    @Override
    public boolean advanceLastUsedTotpStep(String userId, long step) {
        Query q = Query.query(new Criteria().andOperator(
                where("userId").is(userId),
                new Criteria().orOperator(where("lastUsedTotpStep").is(null), where("lastUsedTotpStep").lt(step))));
        return mongo.updateFirst(q, Update.update("lastUsedTotpStep", step), MongoUserCredential.class)
                .getModifiedCount() == 1;
    }

    private static Long newer(Long a, Long b) {
        if (a == null) return b;
        if (b == null) return a;
        return Math.max(a, b);
    }

    @Override
    public void deleteByUserId(String userId) {
        mongo.remove(Query.query(where("userId").is(userId)), MongoUserCredential.class);
    }

    private UserCredential toDomain(MongoUserCredential d) {
        UserCredential c = new UserCredential(d.getUserId());
        c.setPasswordHash(d.getPasswordHash());
        c.setPinHash(d.getPinHash());
        c.setTotpSecret(d.getTotpSecret());
        c.setBackupCodesEncrypted(d.getBackupCodes());
        c.setResetTokenHash(d.getResetTokenHash());
        c.setResetTokenExpiresAt(d.getResetTokenExpiresAt());
        c.setResetTokenUsed(d.isResetTokenUsed());
        c.setLastUsedTotpStep(d.getLastUsedTotpStep());
        c.setUpdatedAt(d.getUpdatedAt());
        return c;
    }

    private MongoUserCredential toDocument(UserCredential c) {
        MongoUserCredential d = new MongoUserCredential();
        d.setUserId(c.getUserId());
        d.setPasswordHash(c.getPasswordHash());
        d.setPinHash(c.getPinHash());
        d.setTotpSecret(c.getTotpSecret());
        d.setBackupCodes(c.getBackupCodesEncrypted());
        d.setResetTokenHash(c.getResetTokenHash());
        d.setResetTokenExpiresAt(ms(c.getResetTokenExpiresAt()));
        d.setResetTokenUsed(c.isResetTokenUsed());
        d.setLastUsedTotpStep(c.getLastUsedTotpStep());
        return d;
    }
}
