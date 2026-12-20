package dev.tsk.auth.core.notify;

import dev.tsk.auth.core.model.EventSeverity;
import dev.tsk.auth.core.model.NotificationPreference;
import dev.tsk.auth.core.port.NotificationPreferenceStore;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class EmailAlertPolicyTest {

    private static final class MapStore implements NotificationPreferenceStore {
        final Map<String, NotificationPreference> prefs = new HashMap<>();
        @Override public Optional<NotificationPreference> findByUserId(String id) { return Optional.ofNullable(prefs.get(id)); }
        @Override public NotificationPreference save(NotificationPreference p) { prefs.put(p.getUserId(), p); return p; }
        @Override public void deleteByUserId(String id) { prefs.remove(id); }
        void choose(String user, EventSeverity level) { save(new NotificationPreference(user, level, Instant.now())); }
    }

    private final MapStore store = new MapStore();
    private final EmailAlertPolicy policy = new EmailAlertPolicy(store, EventSeverity.MEDIUM);

    @Test
    void criticalIsAlwaysEmailedWhateverTheUserChose() {
        for (EventSeverity choice : new EventSeverity[]{EventSeverity.LOW, EventSeverity.MEDIUM, EventSeverity.CRITICAL}) {
            store.choose("u1", choice);
            assertTrue(policy.shouldEmail("u1", EventSeverity.CRITICAL), "critical must be sent with threshold " + choice);
        }
        assertTrue(policy.shouldEmail("never-chose-anything", EventSeverity.CRITICAL));
    }

    @Test
    void zeroIsNeverEmailed() {
        store.choose("u1", EventSeverity.LOW);
        assertFalse(policy.shouldEmail("u1", EventSeverity.ZERO));
        assertFalse(policy.shouldEmail("u1", null));
    }

    @Test
    void theDefaultThresholdAppliesWhenTheUserNeverChose() {
        assertEquals(EventSeverity.MEDIUM, policy.thresholdFor("new-user"));
        assertTrue(policy.shouldEmail("new-user", EventSeverity.MEDIUM));
        assertFalse(policy.shouldEmail("new-user", EventSeverity.LOW));
    }

    @Test
    void aUserWhoChoseLowGetsLowAndAbove() {
        store.choose("u1", EventSeverity.LOW);
        assertTrue(policy.shouldEmail("u1", EventSeverity.LOW));
        assertTrue(policy.shouldEmail("u1", EventSeverity.MEDIUM));
    }

    @Test
    void aUserWhoChoseCriticalOnlyGetsOnlyCritical() {
        store.choose("u1", EventSeverity.CRITICAL);
        assertFalse(policy.shouldEmail("u1", EventSeverity.MEDIUM));
        assertFalse(policy.shouldEmail("u1", EventSeverity.LOW));
        assertTrue(policy.shouldEmail("u1", EventSeverity.CRITICAL));
    }

    @Test
    void aStoredZeroOrNullChoiceIsIgnoredNotObeyed() {
        store.choose("u1", EventSeverity.ZERO);              // not a selectable threshold: must not mean "email everything"
        assertEquals(EventSeverity.MEDIUM, policy.thresholdFor("u1"));
        store.choose("u2", null);
        assertEquals(EventSeverity.MEDIUM, policy.thresholdFor("u2"));
    }

    @Test
    void theGlobalDefaultMustBeASelectableLevel() {
        assertThrows(IllegalArgumentException.class, () -> new EmailAlertPolicy(store, EventSeverity.ZERO));
        assertThrows(IllegalArgumentException.class, () -> new EmailAlertPolicy(store, null));
        assertEquals(EventSeverity.LOW, new EmailAlertPolicy(store, EventSeverity.LOW).defaultThreshold());
    }
}
