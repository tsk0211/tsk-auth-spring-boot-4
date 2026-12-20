package dev.tsk.auth.adapter.mongo.store;

import dev.tsk.auth.adapter.mongo.entity.MongoAuthSession;
import dev.tsk.auth.core.model.AuthSessionModel;
import dev.tsk.auth.core.port.SessionStore;
import org.springframework.data.domain.Sort;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.data.mongodb.core.query.Update;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.springframework.data.mongodb.core.query.Criteria.where;

public class MongoSessionStore implements SessionStore {

    /** Shared id assigner; Spring replaces the default with the configured bean. */
    private dev.tsk.auth.core.id.IdAssigner ids = dev.tsk.auth.core.id.IdAssigner.withDefaults();

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setIds(dev.tsk.auth.core.id.IdAssigner ids) { this.ids = ids; }


    /** Mongo stores dates at millisecond precision; truncate so save() returns what a read would. */
    private static Instant ms(Instant i) {
        return i == null ? null : i.truncatedTo(ChronoUnit.MILLIS);
    }

    private final MongoTemplate mongo;

    public MongoSessionStore(MongoTemplate mongo) {
        this.mongo = mongo;
    }

    @Override
    public AuthSessionModel save(AuthSessionModel session) {
        MongoAuthSession doc = toDocument(session);
        // createdAt is write-once (the JPA column is updatable=false): keep the stored value on re-save.
        MongoAuthSession existing = doc.getId() == null ? null : mongo.findById(doc.getId(), MongoAuthSession.class);
        if (doc.getId() == null) doc.setId(ids.generate(dev.tsk.auth.core.model.AuthSessionModel.class));
        doc.setCreatedAt(existing != null && existing.getCreatedAt() != null ? existing.getCreatedAt()
                : session.getCreatedAt() != null ? session.getCreatedAt().truncatedTo(ChronoUnit.MILLIS) : Instant.now().truncatedTo(ChronoUnit.MILLIS));
        // the refresh-token version is moved only by advanceRefreshVersion; a full save must not rewind it
        doc.setRefreshVersion(existing != null ? existing.getRefreshVersion() : null);
        doc.setRefreshVersionAt(existing != null ? existing.getRefreshVersionAt() : null);
        return toDomain(mongo.save(doc));
    }

    @Override
    public boolean recordRotation(String sessionId, Instant newExpiresAt, long refreshTtlMs, Instant now) {
        Instant at = ms(now);
        return mongo.updateFirst(
                Query.query(where("id").is(sessionId).and("revoked").is(false)),
                new org.springframework.data.mongodb.core.query.Update()
                        .set("expiresAt", ms(newExpiresAt)).set("refreshTtlMs", refreshTtlMs)
                        .set("rotatedAt", at).set("lastActiveAt", at),
                MongoAuthSession.class).getMatchedCount() == 1;
    }

    @Override
    public boolean supportsRefreshVersions() {
        return true;
    }

    @Override
    public boolean advanceRefreshVersion(String sessionId, long presentedVersion) {
        // Compare-and-set in one update: only while no newer token exists (a missing field counts as 0).
        Query q = Query.query(where("id").is(sessionId).orOperator(
                org.springframework.data.mongodb.core.query.Criteria.where("refreshVersion").is(null),
                org.springframework.data.mongodb.core.query.Criteria.where("refreshVersion").lte(presentedVersion)));
        return mongo.updateFirst(q, new org.springframework.data.mongodb.core.query.Update()
                        .set("refreshVersion", presentedVersion + 1).set("refreshVersionAt", ms(Instant.now())),
                MongoAuthSession.class).getMatchedCount() == 1;
    }

    @Override
    public boolean wasRefreshVersionAdvancedSince(String sessionId, long presentedVersion, Instant since) {
        return mongo.exists(Query.query(where("id").is(sessionId).and("revoked").is(false)
                        .and("refreshVersion").is(presentedVersion + 1).and("refreshVersionAt").gte(ms(since))),
                MongoAuthSession.class);
    }

    @Override
    public AuthSessionModel create(AuthSessionModel session) {
        MongoAuthSession doc = toDocument(session);
        if (doc.getId() == null) doc.setId(ids.generate(dev.tsk.auth.core.model.AuthSessionModel.class));
        doc.setCreatedAt(session.getCreatedAt() != null ? session.getCreatedAt().truncatedTo(ChronoUnit.MILLIS)
                : Instant.now().truncatedTo(ChronoUnit.MILLIS));
        return toDomain(mongo.insert(doc));   // throws DuplicateKeyException instead of overwriting
    }

    @Override
    public Optional<AuthSessionModel> findById(String id) {
        return Optional.ofNullable(mongo.findById(id, MongoAuthSession.class)).map(this::toDomain);
    }

    @Override
    public List<AuthSessionModel> findAllByUserId(String userId) {
        // All non-expired sessions regardless of revoked status (for the device list).
        Query q = Query.query(where("userId").is(userId).and("expiresAt").gt(Instant.now().truncatedTo(ChronoUnit.MILLIS)))
                .with(Sort.by(Sort.Direction.DESC, "createdAt"));
        return mongo.find(q, MongoAuthSession.class).stream().map(this::toDomain).toList();
    }

    @Override
    public void revokeAllByUserId(String userId) {
        mongo.updateMulti(Query.query(where("userId").is(userId).and("revoked").is(false)),
                revokeUpdate(), MongoAuthSession.class);
    }

    @Override
    public void revokeById(String id) {
        // Targeted update — never reads the row first, so a concurrent save() on other fields
        // cannot cause a stale overwrite.
        mongo.updateFirst(Query.query(where("id").is(id).and("revoked").is(false)),
                revokeUpdate(), MongoAuthSession.class);
    }

    @Override
    public void revokeAllByUserIdExcept(String userId, String currentSessionId) {
        mongo.updateMulti(
                Query.query(where("userId").is(userId).and("id").ne(currentSessionId).and("revoked").is(false)),
                revokeUpdate(), MongoAuthSession.class);
    }

    @Override
    public void touchLastActiveAt(String sessionId, Instant lastActiveAt) {
        mongo.updateFirst(Query.query(where("id").is(sessionId)),
                Update.update("lastActiveAt", lastActiveAt), MongoAuthSession.class);
    }

    @Override
    public void updateGeolocation(String sessionId, String geolocationJson) {
        mongo.updateFirst(Query.query(where("id").is(sessionId)),
                Update.update("geolocationData", geolocationJson), MongoAuthSession.class);
    }

    private static Update revokeUpdate() {
        return new Update().set("revoked", true).set("rotatedAt", Instant.now().truncatedTo(ChronoUnit.MILLIS));
    }

    private AuthSessionModel toDomain(MongoAuthSession d) {
        AuthSessionModel m = new AuthSessionModel();
        m.setId(d.getId());
        m.setUserId(d.getUserId());
        m.setExpiresAt(d.getExpiresAt());
        m.setRevoked(d.isRevoked());
        m.setDeviceInfo(d.getDeviceInfo());
        m.setIpAddress(d.getIpAddress());
        m.setCreatedAt(d.getCreatedAt());
        m.setRotatedAt(d.getRotatedAt());
        m.setLastActiveAt(d.getLastActiveAt());
        m.setGeolocationData(d.getGeolocationData());
        m.setRefreshTtlMs(d.getRefreshTtlMs());
        return m;
    }

    private MongoAuthSession toDocument(AuthSessionModel m) {
        MongoAuthSession d = new MongoAuthSession();
        d.setId(m.getId());
        d.setUserId(m.getUserId());
        d.setExpiresAt(ms(m.getExpiresAt()));
        d.setRevoked(m.isRevoked());
        d.setDeviceInfo(m.getDeviceInfo());
        d.setIpAddress(m.getIpAddress());
        d.setRotatedAt(ms(m.getRotatedAt()));
        d.setLastActiveAt(ms(m.getLastActiveAt()));
        d.setGeolocationData(m.getGeolocationData());
        d.setRefreshTtlMs(m.getRefreshTtlMs());
        return d;
    }
}
