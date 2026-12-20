package dev.tsk.auth.adapter.jpa.store;

import dev.tsk.auth.adapter.jpa.repository.JpaNotificationPreferenceRepository;
import dev.tsk.auth.core.model.EventSeverity;
import dev.tsk.auth.core.model.NotificationPreference;
import dev.tsk.auth.core.notify.EmailAlertPolicy;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;

import java.time.Instant;
import java.time.temporal.ChronoUnit;

import static org.junit.jupiter.api.Assertions.*;

class JpaNotificationPreferenceStoreTest extends AbstractJpaStoreTest {

    @Autowired JpaNotificationPreferenceRepository repo;
    @Autowired JdbcTemplate jdbc;

    private JpaNotificationPreferenceStore store;

    @BeforeEach
    void setUp() {
        store = new JpaNotificationPreferenceStore(repo);
    }

    @Test
    void roundTripsAChoice() {
        Instant at = Instant.now().truncatedTo(ChronoUnit.MILLIS);
        store.save(new NotificationPreference("u1", EventSeverity.LOW, at));
        sync();

        NotificationPreference read = store.findByUserId("u1").orElseThrow();
        assertEquals(EventSeverity.LOW, read.getEmailMinSeverity());
        assertEquals(at, read.getUpdatedAt().truncatedTo(ChronoUnit.MILLIS));
        assertTrue(store.findByUserId("nobody").isEmpty());
    }

    @Test
    void savingAgainReplacesRatherThanDuplicates() {
        store.save(new NotificationPreference("u1", EventSeverity.LOW, null));
        sync();
        store.save(new NotificationPreference("u1", EventSeverity.CRITICAL, null));
        sync();

        assertEquals(EventSeverity.CRITICAL, store.findByUserId("u1").orElseThrow().getEmailMinSeverity());
        assertEquals(1L, repo.count());
    }

    @Test
    void usersAreIndependent() {
        store.save(new NotificationPreference("u1", EventSeverity.LOW, null));
        store.save(new NotificationPreference("u2", EventSeverity.CRITICAL, null));
        sync();
        assertEquals(EventSeverity.LOW, store.findByUserId("u1").orElseThrow().getEmailMinSeverity());
        assertEquals(EventSeverity.CRITICAL, store.findByUserId("u2").orElseThrow().getEmailMinSeverity());
    }

    @Test
    void deleteRemovesOnlyThatUsersChoice() {
        store.save(new NotificationPreference("u1", EventSeverity.LOW, null));
        store.save(new NotificationPreference("u2", EventSeverity.LOW, null));
        sync();
        store.deleteByUserId("u1");
        sync();
        assertTrue(store.findByUserId("u1").isEmpty());
        assertTrue(store.findByUserId("u2").isPresent());
        store.deleteByUserId("never-existed");   // no-op, no throw
    }

    @Test
    void anUnreadableStoredValueReadsAsNoChoiceSoTheDefaultApplies() {
        store.save(new NotificationPreference("u1", EventSeverity.LOW, null));
        sync();
        jdbc.update("UPDATE tsk_auth_notification_preference SET email_min_severity = 'GARBAGE' WHERE user_id = 'u1'");

        assertNull(store.findByUserId("u1").orElseThrow().getEmailMinSeverity());
        // ...and the policy then falls back to the default instead of throwing or obeying garbage
        assertEquals(EventSeverity.MEDIUM, new EmailAlertPolicy(store, EventSeverity.MEDIUM).thresholdFor("u1"));
    }
}
