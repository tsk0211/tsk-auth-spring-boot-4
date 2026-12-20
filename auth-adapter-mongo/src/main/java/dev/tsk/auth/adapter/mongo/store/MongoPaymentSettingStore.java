package dev.tsk.auth.adapter.mongo.store;

import dev.tsk.payments.port.PaymentSettingStore;
import org.bson.Document;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.data.mongodb.core.query.Update;

import java.time.Clock;
import java.util.Date;
import java.util.Optional;

/** Runtime settings of tsk-payments (the on/off switch) in MongoDB, collection {@value #COLLECTION}. */
public class MongoPaymentSettingStore implements PaymentSettingStore {

    public static final String COLLECTION = "tsk_payment_settings";

    private final MongoTemplate mongo;
    private final Clock clock;

    public MongoPaymentSettingStore(MongoTemplate mongo, Clock clock) {
        this.mongo = mongo;
        this.clock = clock;
    }

    @Override
    public Optional<String> get(String key) {
        Document d = mongo.findOne(new Query(Criteria.where("_id").is(key)), Document.class, COLLECTION);
        return d == null ? Optional.empty() : Optional.ofNullable(d.getString("value"));
    }

    @Override
    public void put(String key, String value, String actor) {
        mongo.upsert(new Query(Criteria.where("_id").is(key)),
                new Update().set("value", value).set("updatedBy", actor).set("updatedAt", Date.from(clock.instant())), COLLECTION);
    }
}
