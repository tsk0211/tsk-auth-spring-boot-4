package dev.tsk.auth.adapter.mongo.store;

import dev.tsk.payments.port.WebhookEventStore;
import org.bson.Document;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.data.mongodb.core.query.Update;

import java.time.Duration;
import java.time.Instant;
import java.util.Date;

/**
 * Seen gateway events in MongoDB, collection {@value #COLLECTION}. A new event is claimed by inserting it (the {@code _id}
 * stops a second insert); a failed or stale claim is taken over by one conditional update.
 */
public class MongoPaymentWebhookEventStore implements WebhookEventStore {

    public static final String COLLECTION = "tsk_payment_webhook_events";

    private final MongoTemplate mongo;

    public MongoPaymentWebhookEventStore(MongoTemplate mongo) {
        this.mongo = mongo;
    }

    @Override
    public boolean claim(String provider, String eventId, Instant now, Duration staleAfter) {
        String key = provider + ":" + eventId;
        try {
            mongo.insert(new Document("_id", key).append("state", "PROCESSING").append("updatedAt", Date.from(now)), COLLECTION);
            return true;
        } catch (DuplicateKeyException seen) {
            Criteria retake = new Criteria().orOperator(Criteria.where("state").is("FAILED"),
                    Criteria.where("state").is("PROCESSING").and("updatedAt").lt(Date.from(now.minus(staleAfter))));
            Query query = new Query(new Criteria().andOperator(Criteria.where("_id").is(key), retake));
            Update update = new Update().set("state", "PROCESSING").set("updatedAt", Date.from(now)).unset("error");
            return mongo.updateFirst(query, update, COLLECTION).getModifiedCount() > 0;
        }
    }

    @Override
    public void markProcessed(String provider, String eventId, Instant now) {
        set(provider, eventId, new Update().set("state", "PROCESSED").set("updatedAt", Date.from(now)).unset("error"));
    }

    @Override
    public void markFailed(String provider, String eventId, String error, Instant now) {
        String clipped = error == null || error.length() <= 200 ? error : error.substring(0, 200);
        set(provider, eventId, new Update().set("state", "FAILED").set("updatedAt", Date.from(now)).set("error", clipped));
    }

    private void set(String provider, String eventId, Update update) {
        mongo.updateFirst(new Query(Criteria.where("_id").is(provider + ":" + eventId)), update, COLLECTION);
    }
}
