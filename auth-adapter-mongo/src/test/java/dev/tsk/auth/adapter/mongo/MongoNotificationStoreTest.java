package dev.tsk.auth.adapter.mongo;

import dev.tsk.auth.adapter.mongo.entity.MongoAuthNotification;
import dev.tsk.auth.adapter.mongo.repository.MongoNotificationRepository;
import dev.tsk.auth.adapter.mongo.store.MongoNotificationStore;
import dev.tsk.auth.core.model.AuthNotification;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.data.mongodb.test.autoconfigure.DataMongoTest;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.data.domain.Sort;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.index.Index;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Exercises MongoNotificationStore against an embedded Mongo (de.flapdoodle) instance —
 * confirms the round trip works and, critically, that the unique index on eventId
 * (created by MongoAdapterAutoConfiguration.ensureIndexes()) is actually enforced by
 * the database, not just assumed.
 */
@org.junit.jupiter.api.extension.ExtendWith(dev.tsk.auth.adapter.mongo.MongoTestEnvironment.class)
@DataMongoTest
class MongoNotificationStoreTest {

    // This module has no @SpringBootApplication class (it's a library, not an app) — @DataMongoTest
    // needs one to bootstrap from. This minimal nested config is Spring Boot's documented fix for
    // slice tests in exactly this situation.
    @SpringBootConfiguration
    @EnableAutoConfiguration
    static class TestConfig {}

    @Autowired
    private MongoNotificationRepository repo;

    @Autowired
    private MongoTemplate mongoTemplate;

    private MongoNotificationStore store;

    @BeforeEach
    void setUp() {
        mongoTemplate.dropCollection(MongoAuthNotification.class);
        mongoTemplate.indexOps(MongoAuthNotification.class)
                .createIndex(new Index().on("eventId", Sort.Direction.ASC).unique());
        store = new MongoNotificationStore(repo, mongoTemplate);
    }

    @Test
    void roundTripsANotification() {
        store.store(notification("evt-1", "user-1"));

        List<AuthNotification> results = store.getUserNotifications("user-1", null, 10, 0);

        assertEquals(1, results.size());
        assertEquals("evt-1", results.get(0).getEventId());
        assertEquals("Hello", results.get(0).getMessage());
    }

    @Test
    void existsByEventIdPreCheckSkipsDuplicates() {
        store.store(notification("evt-dup", "user-2"));
        store.store(notification("evt-dup", "user-2"));

        assertEquals(1, store.getUserNotifications("user-2", null, 10, 0).size());
    }

    @Test
    void uniqueIndexOnEventIdIsEnforcedAtDbLevel() {
        repo.save(rawEntity("evt-race", "user-3"));

        MongoAuthNotification duplicate = rawEntity("evt-race", "user-3");
        assertThrows(DuplicateKeyException.class, () -> repo.save(duplicate));
    }

    @Test
    void markAllAsReadUpdatesOnlyThatUsersUnread() {
        store.store(notification("evt-4", "user-4"));
        store.store(notification("evt-5", "user-4"));
        store.store(notification("evt-6", "user-5"));

        int updated = store.markAllAsRead("user-4");

        assertEquals(2, updated);
        assertEquals(0, store.countUnread("user-4"));
        assertEquals(1, store.countUnread("user-5"));
    }

    private AuthNotification notification(String eventId, String userId) {
        AuthNotification n = new AuthNotification();
        n.setId(UUID.randomUUID().toString());
        n.setEventId(eventId);
        n.setUserId(userId);
        n.setEventType("LOGIN_SUCCESS");
        n.setMessage("Hello");
        n.setMetadata(Map.of("ipAddress", "1.2.3.4"));
        n.setCreatedAt(Instant.now());
        return n;
    }

    private MongoAuthNotification rawEntity(String eventId, String userId) {
        MongoAuthNotification e = new MongoAuthNotification();
        e.setId(UUID.randomUUID().toString());
        e.setEventId(eventId);
        e.setUserId(userId);
        e.setEventType("LOGIN_SUCCESS");
        e.setMessage("Hello");
        e.setCreatedAt(Instant.now());
        return e;
    }
}
