package dev.tsk.auth.adapter.mongo.store;

import dev.tsk.auth.adapter.mongo.entity.TskMongoUser;
import dev.tsk.auth.adapter.mongo.schema.MongoAuthSchemaInitializer;
import org.junit.jupiter.api.BeforeEach;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.data.mongodb.test.autoconfigure.DataMongoTest;
import org.springframework.data.mongodb.core.MongoTemplate;

/**
 * Shared setup for the store tests: runs against the same embedded Mongo as MongoNotificationStoreTest,
 * wipes the database before each test, then runs the real {@link MongoAuthSchemaInitializer} so the
 * tests exercise the unique/partial/collation indexes the adapter creates in production — not an
 * approximation of them.
 */
@org.junit.jupiter.api.extension.ExtendWith(dev.tsk.auth.adapter.mongo.MongoTestEnvironment.class)
@DataMongoTest
abstract class AbstractMongoStoreTest {

    // This module has no @SpringBootApplication class (it's a library) — see MongoNotificationStoreTest.
    @SpringBootConfiguration
    @EnableAutoConfiguration
    static class TestConfig {}

    @Autowired
    protected MongoTemplate mongo;

    @BeforeEach
    void resetDatabase() {
        mongo.getDb().drop();
        newInitializer(true).initialize();
    }

    protected MongoAuthSchemaInitializer newInitializer(boolean seed) {
        return new MongoAuthSchemaInitializer(mongo, TskMongoUser.class, true, seed);
    }
}
