package dev.tsk.auth.adapter.mongo.store;

import dev.tsk.email.outbox.BounceType;
import dev.tsk.email.outbox.EmailOutboxStore;
import dev.tsk.email.outbox.OutboxEntry;
import dev.tsk.email.outbox.OutboxStatus;
import org.bson.Document;
import org.springframework.data.domain.Sort;
import org.springframework.data.mongodb.core.FindAndModifyOptions;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.index.Index;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.data.mongodb.core.query.Update;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Optional;

/**
 * The email outbox in MongoDB ({@code tsk.email.outbox.store=mongo}), collection {@value #COLLECTION}.
 *
 * <p>{@code dueAt} is when the entry next needs a worker: {@code nextAttemptAt} while waiting, {@code leaseUntil} while
 * being sent, absent once sent or dead. A worker claims one entry at a time with {@code findAndModify} on
 * {@code dueAt <= now}, which Mongo applies atomically per document, so two workers never claim the same entry.
 * Later changes match the worker's own lease.
 */
public class MongoEmailOutboxStore implements EmailOutboxStore {

    public static final String COLLECTION = "tsk_email_outbox";

    private final MongoTemplate mongo;

    public MongoEmailOutboxStore(MongoTemplate mongo) {
        this.mongo = mongo;
    }

    /** Indexes for claiming, listing dead entries and purging. Safe to call repeatedly. */
    public void createIndexes() {
        var ops = mongo.indexOps(COLLECTION);
        ops.createIndex(new Index().on("dueAt", Sort.Direction.ASC).sparse().named("tsk_email_outbox_due"));
        ops.createIndex(new Index().on("status", Sort.Direction.ASC).on("updatedAt", Sort.Direction.DESC)
                .named("tsk_email_outbox_status_updated"));
    }

    @Override
    public boolean add(OutboxEntry e) {
        Document d = new Document("_id", e.id())
                .append("status", e.status().name())
                .append("payload", e.payload())
                .append("type", e.type())
                .append("subject", e.subject())
                .append("maskedRecipient", e.maskedRecipient())
                .append("attempts", e.attempts())
                .append("nextAttemptAt", date(e.nextAttemptAt()))
                .append("leaseUntil", date(e.leaseUntil()))
                .append("dueAt", date(e.status() == OutboxStatus.SENDING ? e.leaseUntil() : e.nextAttemptAt()))
                .append("lastError", OutboxEntry.clip(e.lastError()))
                .append("createdAt", date(e.createdAt()))
                .append("updatedAt", date(e.updatedAt()));
        mongo.insert(d, COLLECTION);
        return true;
    }

    @Override
    public List<OutboxEntry> claimDue(Instant now, int limit, Duration lease) {
        Date until = date(now.plus(lease));
        Query due = new Query(Criteria.where("dueAt").lte(date(now))
                .and("status").in(OutboxStatus.PENDING.name(), OutboxStatus.SENDING.name()))
                .with(Sort.by("dueAt", "createdAt"));
        Update claim = new Update().set("status", OutboxStatus.SENDING.name()).set("leaseUntil", until)
                .set("dueAt", until).set("updatedAt", date(now));
        List<OutboxEntry> claimed = new ArrayList<>(limit);
        for (int i = 0; i < limit; i++) {
            Document d = mongo.findAndModify(due, claim, FindAndModifyOptions.options().returnNew(true), Document.class, COLLECTION);
            if (d == null) break;
            claimed.add(toEntry(d));
        }
        return claimed;
    }

    private static Query leased(String id, Instant leaseUntil) {
        return new Query(Criteria.where("_id").is(id).and("status").is(OutboxStatus.SENDING.name())
                .and("leaseUntil").is(date(leaseUntil)));
    }

    @Override
    public boolean markSent(String id, Instant leaseUntil, Instant now) {
        Update u = new Update().set("status", OutboxStatus.SENT.name()).unset("payload").unset("leaseUntil")
                .unset("dueAt").set("updatedAt", date(now));
        return mongo.updateFirst(leased(id, leaseUntil), u, COLLECTION).getModifiedCount() == 1;
    }

    @Override
    public boolean markRetry(String id, Instant leaseUntil, int attempts, Instant nextAttemptAt, String error, Instant now) {
        Update u = new Update().set("status", OutboxStatus.PENDING.name()).set("attempts", attempts)
                .set("nextAttemptAt", date(nextAttemptAt)).set("dueAt", date(nextAttemptAt)).unset("leaseUntil")
                .set("lastError", OutboxEntry.clip(error)).set("updatedAt", date(now));
        return mongo.updateFirst(leased(id, leaseUntil), u, COLLECTION).getModifiedCount() == 1;
    }

    @Override
    public boolean markDead(String id, Instant leaseUntil, int attempts, String error, Instant now) {
        Update u = new Update().set("status", OutboxStatus.DEAD.name()).set("attempts", attempts).unset("leaseUntil")
                .unset("dueAt").set("lastError", OutboxEntry.clip(error)).set("updatedAt", date(now));
        return mongo.updateFirst(leased(id, leaseUntil), u, COLLECTION).getModifiedCount() == 1;
    }

    @Override
    public boolean recordBounce(String id, BounceType type, String reason, Instant now) {
        Update u = new Update().set("bounceType", type.name()).set("bounceReason", OutboxEntry.clip(reason))
                .set("updatedAt", date(now));
        if (mongo.updateFirst(new Query(Criteria.where("_id").is(id)), u, COLLECTION).getMatchedCount() == 0) return false;
        if (type == BounceType.HARD) {
            Query unsent = new Query(Criteria.where("_id").is(id)
                    .and("status").in(OutboxStatus.PENDING.name(), OutboxStatus.SENDING.name()));
            mongo.updateFirst(unsent, new Update().set("status", OutboxStatus.DEAD.name()).unset("leaseUntil")
                    .unset("dueAt").set("lastError", "bounce:" + type).set("updatedAt", date(now)), COLLECTION);
        }
        return true;
    }

    @Override
    public Optional<OutboxEntry> find(String id) {
        return Optional.ofNullable(mongo.findById(id, Document.class, COLLECTION)).map(MongoEmailOutboxStore::toEntry);
    }

    @Override
    public List<OutboxEntry> findDead(int limit) {
        Query q = new Query(Criteria.where("status").is(OutboxStatus.DEAD.name()))
                .with(Sort.by(Sort.Direction.DESC, "updatedAt")).limit(limit);
        return mongo.find(q, Document.class, COLLECTION).stream().map(MongoEmailOutboxStore::toEntry).toList();
    }

    @Override
    public boolean requeue(String id, Instant now) {
        Query q = new Query(Criteria.where("_id").is(id).and("status").is(OutboxStatus.DEAD.name()).and("payload").ne(null));
        Update u = new Update().set("status", OutboxStatus.PENDING.name()).set("attempts", 0)
                .set("nextAttemptAt", date(now)).set("dueAt", date(now)).set("updatedAt", date(now));
        return mongo.updateFirst(q, u, COLLECTION).getModifiedCount() == 1;
    }

    @Override
    public long purgeFinishedBefore(Instant cutoff) {
        Query q = new Query(Criteria.where("status").in(OutboxStatus.SENT.name(), OutboxStatus.DEAD.name())
                .and("updatedAt").lt(date(cutoff)));
        return mongo.remove(q, COLLECTION).getDeletedCount();
    }

    @Override
    public long countWaiting() {
        return mongo.count(new Query(Criteria.where("status").in(OutboxStatus.PENDING.name(), OutboxStatus.SENDING.name())),
                COLLECTION);
    }

    private static Date date(Instant i) {
        return i == null ? null : Date.from(i);
    }

    private static Instant instant(Document d, String key) {
        Date v = d.getDate(key);
        return v == null ? null : v.toInstant();
    }

    static OutboxEntry toEntry(Document d) {
        String bounce = d.getString("bounceType");
        return new OutboxEntry(d.getString("_id"), OutboxStatus.valueOf(d.getString("status")), d.getString("payload"),
                d.getString("type"), d.getString("subject"), d.getString("maskedRecipient"),
                d.getInteger("attempts", 0), instant(d, "nextAttemptAt"), instant(d, "leaseUntil"), d.getString("lastError"),
                bounce == null ? null : BounceType.valueOf(bounce), d.getString("bounceReason"),
                instant(d, "createdAt"), instant(d, "updatedAt"));
    }
}
