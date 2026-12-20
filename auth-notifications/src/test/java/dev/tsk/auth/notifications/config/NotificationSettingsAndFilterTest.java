package dev.tsk.auth.notifications.config;

import dev.tsk.auth.core.model.EventSeverity;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.notifications.support.NotificationFilter;
import org.junit.jupiter.api.Test;
import org.springframework.mock.env.MockEnvironment;

import static org.junit.jupiter.api.Assertions.*;

class NotificationSettingsAndFilterTest {

    @Test
    void defaultsHideRoutineEventsAndKeepTheRest() {
        MockEnvironment env = new MockEnvironment();
        NotificationFilter f = new NotificationFilter(NotificationSettings.severityPolicy(env), NotificationSettings.includeLevelZero(env));
        assertTrue(f.admit(EventType.LOGIN_SUCCESS).isEmpty());                               // level zero is off by default
        assertEquals(EventSeverity.CRITICAL, f.admit(EventType.PASSWORD_CHANGED).orElseThrow());
        assertEquals(EventSeverity.MEDIUM, f.admit(EventType.PIN_CHANGED).orElseThrow());
        assertEquals(EventSeverity.MEDIUM, NotificationSettings.defaultEmailLevel(env));
    }

    @Test
    void levelZeroCanBeSwitchedOn() {
        MockEnvironment env = new MockEnvironment().withProperty("tsk.auth.notifications.include-level-zero", "true");
        NotificationFilter f = new NotificationFilter(NotificationSettings.severityPolicy(env), NotificationSettings.includeLevelZero(env));
        assertEquals(EventSeverity.ZERO, f.admit(EventType.LOGIN_SUCCESS).orElseThrow());
    }

    @Test
    void perEventOverridesAreApplied() {
        MockEnvironment env = new MockEnvironment()
                .withProperty("tsk.auth.notifications.severity.PIN_CHANGED", "LOW")
                .withProperty("tsk.auth.notifications.severity.api-key-created", "critical");
        var policy = NotificationSettings.severityPolicy(env);
        assertEquals(EventSeverity.LOW, policy.severityOf(EventType.PIN_CHANGED));
        assertEquals(EventSeverity.CRITICAL, policy.severityOf(EventType.API_KEY_CREATED));
    }

    @Test
    void badConfigurationFailsStartupNamingTheValue() {
        IllegalStateException e1 = assertThrows(IllegalStateException.class, () -> NotificationSettings.severityPolicy(
                new MockEnvironment().withProperty("tsk.auth.notifications.severity.NOT_AN_EVENT", "LOW")));
        assertTrue(e1.getMessage().contains("NOT_AN_EVENT"));
        IllegalStateException e2 = assertThrows(IllegalStateException.class, () -> NotificationSettings.severityPolicy(
                new MockEnvironment().withProperty("tsk.auth.notifications.severity.PIN_SET", "URGENT")));
        assertTrue(e2.getMessage().contains("URGENT"));
        assertThrows(IllegalStateException.class, () -> NotificationSettings.defaultEmailLevel(
                new MockEnvironment().withProperty("tsk.auth.notifications.default-email-level", "ZERO")));
    }

    @Test
    void admitAllKeepsTheOldBehaviourForCodeThatBuildsPublishersByHand() {
        assertTrue(NotificationFilter.admitAll().admit(EventType.LOGIN_SUCCESS).isPresent());
    }
}
