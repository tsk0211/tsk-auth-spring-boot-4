package dev.tsk.auth.adapter.mongo.store;

import dev.tsk.auth.core.model.SubscriptionHistoryEntry;
import dev.tsk.auth.core.model.SubscriptionInfo;
import dev.tsk.auth.core.model.SubscriptionRecord;
import dev.tsk.auth.core.port.SubscriptionStore;
import org.bson.Document;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.data.domain.Sort;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.index.Index;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;

import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Optional;

/** {@link SubscriptionStore} in the {@code tsk_auth_subscriptions} and {@code tsk_auth_subscription_events} collections. */
public class MongoSubscriptionStore implements SubscriptionStore {

    static final String SUBSCRIPTIONS = "tsk_auth_subscriptions";
    static final String EVENTS = "tsk_auth_subscription_events";

    private final MongoTemplate mongo;

    public MongoSubscriptionStore(MongoTemplate mongo) {
        this.mongo = mongo;
    }

    public void createIndexes() {
        mongo.indexOps(EVENTS).createIndex(new Index().on("userId", Sort.Direction.ASC).on("occurredAt", Sort.Direction.DESC)
                .named("tsk_auth_subscription_events_user"));
        mongo.indexOps(SUBSCRIPTIONS).createIndex(new Index().on("planCode", Sort.Direction.ASC).named("tsk_auth_subscriptions_plan"));
        mongo.indexOps(SUBSCRIPTIONS).createIndex(new Index().on("provider", Sort.Direction.ASC).on("providerRef", Sort.Direction.ASC)
                .named("tsk_auth_subscriptions_provider"));
        mongo.indexOps(SUBSCRIPTIONS).createIndex(new Index().on("periodEnd", Sort.Direction.ASC).named("tsk_auth_subscriptions_period_end"));
    }

    @Override
    public Optional<SubscriptionRecord> find(String userId) {
        return Optional.ofNullable(mongo.findById(userId, Document.class, SUBSCRIPTIONS)).map(MongoSubscriptionStore::record);
    }

    @Override
    public boolean insert(SubscriptionRecord r) {
        try {
            mongo.insert(doc(r), SUBSCRIPTIONS);
            return true;
        } catch (DuplicateKeyException e) {
            return false;
        }
    }

    @Override
    public boolean update(SubscriptionRecord r, long expectedRowVersion) {
        Query q = Query.query(Criteria.where("_id").is(r.userId()).and("rowVersion").is(expectedRowVersion));
        return mongo.getCollection(SUBSCRIPTIONS).replaceOne(q.getQueryObject(), doc(r)).getModifiedCount() > 0;
    }

    @Override
    public Optional<SubscriptionRecord> findByProvider(String provider, String providerRef) {
        Query q = Query.query(Criteria.where("provider").is(provider).and("providerRef").is(providerRef));
        return Optional.ofNullable(mongo.findOne(q, Document.class, SUBSCRIPTIONS)).map(MongoSubscriptionStore::record);
    }

    @Override
    public List<SubscriptionRecord> findEnded(Instant before, String freePlan, int limit) {
        Query q = Query.query(Criteria.where("periodEnd").lt(date(before)).and("planCode").ne(freePlan))
                .with(Sort.by(Sort.Direction.ASC, "periodEnd")).limit(Math.max(1, limit));
        return mongo.find(q, Document.class, SUBSCRIPTIONS).stream().map(MongoSubscriptionStore::record).toList();
    }

    @Override
    public void appendHistory(SubscriptionHistoryEntry e) {
        mongo.insert(new Document("_id", e.id()).append("userId", e.userId()).append("occurredAt", date(e.at()))
                .append("source", e.source()).append("actor", e.actor()).append("reason", e.reason()).append("fromPlan", e.fromPlan())
                .append("toPlan", e.toPlan()).append("fromStatus", e.fromStatus()).append("toStatus", e.toStatus()), EVENTS);
    }

    @Override
    public List<SubscriptionHistoryEntry> history(String userId, int limit) {
        Query q = Query.query(Criteria.where("userId").is(userId)).with(Sort.by(Sort.Direction.DESC, "occurredAt")).limit(Math.max(1, limit));
        return mongo.find(q, Document.class, EVENTS).stream().map(d -> new SubscriptionHistoryEntry(d.getString("_id"),
                d.getString("userId"), instant(d, "occurredAt"), d.getString("source"), d.getString("actor"), d.getString("reason"),
                d.getString("fromPlan"), d.getString("toPlan"), d.getString("fromStatus"), d.getString("toStatus"))).toList();
    }

    private static Document doc(SubscriptionRecord r) {
        return new Document("_id", r.userId()).append("planCode", r.planCode()).append("planVersion", r.planVersion())
                .append("status", r.status().name()).append("periodStart", date(r.periodStart())).append("periodEnd", date(r.periodEnd()))
                .append("graceUntil", date(r.graceUntil())).append("cancelAtPeriodEnd", r.cancelAtPeriodEnd())
                .append("provider", r.provider()).append("providerRef", r.providerRef()).append("lastEventAt", date(r.lastEventAt()))
                .append("rowVersion", r.rowVersion()).append("updatedAt", date(r.updatedAt()))
                .append("pendingPlanCode", r.pendingPlanCode()).append("paymentRetryAt", date(r.paymentRetryAt()))
                .append("trialUsed", r.trialUsed());
    }

    private static SubscriptionRecord record(Document d) {
        Number rowVersion = (Number) d.get("rowVersion");
        Number planVersion = (Number) d.get("planVersion");
        return new SubscriptionRecord(d.getString("_id"), d.getString("planCode"), planVersion == null ? 0 : planVersion.intValue(),
                SubscriptionInfo.Status.valueOf(d.getString("status")), instant(d, "periodStart"), instant(d, "periodEnd"),
                instant(d, "graceUntil"), Boolean.TRUE.equals(d.getBoolean("cancelAtPeriodEnd")), d.getString("provider"),
                d.getString("providerRef"), instant(d, "lastEventAt"), rowVersion == null ? 0 : rowVersion.longValue(),
                instant(d, "updatedAt"), d.getString("pendingPlanCode"), instant(d, "paymentRetryAt"),
                Boolean.TRUE.equals(d.getBoolean("trialUsed")));
    }

    private static Date date(Instant i) {
        return i == null ? null : Date.from(i);
    }

    private static Instant instant(Document d, String key) {
        Date v = d.getDate(key);
        return v == null ? null : v.toInstant();
    }
}
