package dev.tsk.auth.adapter.mongo.store;

import dev.tsk.auth.adapter.mongo.entity.MongoNotificationPreference;
import dev.tsk.auth.core.model.EventSeverity;
import dev.tsk.auth.core.model.NotificationPreference;
import dev.tsk.auth.core.notify.EmailAlertPolicy;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.time.temporal.ChronoUnit;

import static org.junit.jupiter.api.Assertions.*;

class NotificationPreferenceStoreTest extends AbstractMongoStoreTest {

    private MongoNotificationPreferenceStore store;

    @BeforeEach
    void setUp() {
        store = new MongoNotificationPreferenceStore(mongo);
    }

    @Test
    void roundTripsAChoice() {
        Instant at = Instant.now().truncatedTo(ChronoUnit.MILLIS);
        store.save(new NotificationPreference("u1", EventSeverity.LOW, at));
        NotificationPreference read = store.findByUserId("u1").orElseThrow();
        assertEquals(EventSeverity.LOW, read.getEmailMinSeverity());
        assertEquals(at, read.getUpdatedAt());
        assertTrue(store.findByUserId("nobody").isEmpty());
    }

    @Test
    void savingAgainReplacesRatherThanDuplicates() {
        store.save(new NotificationPreference("u1", EventSeverity.LOW, null));
        store.save(new NotificationPreference("u1", EventSeverity.CRITICAL, null));
        assertEquals(EventSeverity.CRITICAL, store.findByUserId("u1").orElseThrow().getEmailMinSeverity());
        assertEquals(1L, mongo.count(new org.springframework.data.mongodb.core.query.Query(), MongoNotificationPreference.class));
    }

    @Test
    void deleteRemovesOnlyThatUsersChoice() {
        store.save(new NotificationPreference("u1", EventSeverity.LOW, null));
        store.save(new NotificationPreference("u2", EventSeverity.MEDIUM, null));
        store.deleteByUserId("u1");
        assertTrue(store.findByUserId("u1").isEmpty());
        assertTrue(store.findByUserId("u2").isPresent());
        store.deleteByUserId("never-existed");
    }

    @Test
    void anUnreadableStoredValueReadsAsNoChoiceSoTheDefaultApplies() {
        mongo.save(new MongoNotificationPreference("u1", "GARBAGE", Instant.now()));
        assertNull(store.findByUserId("u1").orElseThrow().getEmailMinSeverity());
        assertEquals(EventSeverity.MEDIUM, new EmailAlertPolicy(store, EventSeverity.MEDIUM).thresholdFor("u1"));
    }
}
