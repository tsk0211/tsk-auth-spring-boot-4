package dev.tsk.auth.adapter.mongo.store;

import com.mongodb.client.model.FindOneAndUpdateOptions;
import com.mongodb.client.model.ReturnDocument;
import dev.tsk.auth.core.port.UsageStore;
import org.bson.Document;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;

import java.time.Instant;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * {@link UsageStore} in the {@code tsk_auth_usage} collection: one document per user, quota key and period, counted with
 * an atomic {@code $inc} upsert so concurrent requests never lose a count.
 */
public class MongoUsageStore implements UsageStore {

    static final String USAGE = "tsk_auth_usage";

    private final MongoTemplate mongo;

    public MongoUsageStore(MongoTemplate mongo) {
        this.mongo = mongo;
    }

    @Override
    public long add(String userId, String key, Instant periodStart, long amount) {
        Document after = mongo.getCollection(USAGE).findOneAndUpdate(new Document("_id", id(userId, key, periodStart)),
                new Document("$inc", new Document("used", amount))
                        .append("$set", new Document("updatedAt", new Date()))
                        .append("$setOnInsert", new Document("userId", userId).append("key", key).append("periodStart", Date.from(periodStart))),
                new FindOneAndUpdateOptions().upsert(true).returnDocument(ReturnDocument.AFTER));
        return used(after);
    }

    @Override
    public long get(String userId, String key, Instant periodStart) {
        return used(mongo.findById(id(userId, key, periodStart), Document.class, USAGE));
    }

    @Override
    public Map<String, Long> all(String userId, Instant periodStart) {
        Map<String, Long> out = new LinkedHashMap<>();
        Query q = Query.query(Criteria.where("userId").is(userId).and("periodStart").is(Date.from(periodStart)));
        for (Document d : mongo.find(q, Document.class, USAGE)) out.put(d.getString("key"), used(d));
        return out;
    }

    private static String id(String userId, String key, Instant periodStart) {
        return userId + "|" + key + "|" + periodStart.toEpochMilli();
    }

    private static long used(Document d) {
        return d != null && d.get("used") instanceof Number n ? n.longValue() : 0L;
    }
}
