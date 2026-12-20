package dev.tsk.auth.adapter.mongo.store;

import dev.tsk.auth.core.port.RuntimeSettingStore;
import org.bson.Document;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.data.mongodb.core.query.Update;

import java.util.Date;
import java.util.Optional;

/** {@link RuntimeSettingStore} in the {@code tsk_auth_runtime_settings} collection. */
public class MongoRuntimeSettingStore implements RuntimeSettingStore {

    static final String COLLECTION = "tsk_auth_runtime_settings";

    private final MongoTemplate mongo;

    public MongoRuntimeSettingStore(MongoTemplate mongo) {
        this.mongo = mongo;
    }

    @Override
    public Optional<String> get(String key) {
        return Optional.ofNullable(mongo.findById(key, Document.class, COLLECTION)).map(d -> d.getString("value"));
    }

    @Override
    public void put(String key, String value, String actor) {
        mongo.upsert(Query.query(Criteria.where("_id").is(key)),
                new Update().set("value", value).set("updatedBy", actor).set("updatedAt", new Date()), COLLECTION);
    }
}
