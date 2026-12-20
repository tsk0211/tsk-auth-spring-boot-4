package dev.tsk.auth.adapter.mongo.store;

import dev.tsk.email.outbox.EmailOutboxStore;
import dev.tsk.email.outbox.testing.EmailOutboxStoreContract;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.mongodb.test.autoconfigure.DataMongoTest;
import org.springframework.data.mongodb.core.MongoTemplate;

/**
 * The outbox contract on MongoDB (embedded, or {@code TSK_TEST_MONGO_URI} in CI). Boots from
 * {@link AbstractMongoStoreTest}'s configuration: a package holds only one {@code @SpringBootConfiguration}.
 */
@org.junit.jupiter.api.extension.ExtendWith(dev.tsk.auth.adapter.mongo.MongoTestEnvironment.class)
@DataMongoTest
class MongoEmailOutboxStoreTest extends EmailOutboxStoreContract {

    @Autowired MongoTemplate mongo;

    @Override
    protected EmailOutboxStore newStore() {
        mongo.dropCollection(MongoEmailOutboxStore.COLLECTION);
        MongoEmailOutboxStore store = new MongoEmailOutboxStore(mongo);
        store.createIndexes();
        return store;
    }
}
