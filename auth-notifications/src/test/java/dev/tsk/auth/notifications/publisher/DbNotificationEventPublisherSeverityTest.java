package dev.tsk.auth.notifications.publisher;

import dev.tsk.auth.core.model.AuthNotification;
import dev.tsk.auth.core.model.EventSeverity;
import dev.tsk.auth.core.notify.EventSeverityPolicy;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.core.port.NotificationPort;
import dev.tsk.auth.core.port.SessionStore;
import dev.tsk.auth.notifications.support.NotificationFilter;
import dev.tsk.auth.notifications.support.NotificationMessageBuilder;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

class DbNotificationEventPublisherSeverityTest {

    private final NotificationPort port = mock(NotificationPort.class);

    private DbNotificationEventPublisher publisher(boolean includeLevelZero) {
        return new DbNotificationEventPublisher(port, mock(SessionStore.class), Runnable::run,
                new NotificationFilter(new EventSeverityPolicy(), includeLevelZero));
    }

    private static AuthEvent event(EventType type) {
        return AuthEvent.of(type, "u1", "local", "10.0.0.1", "Chrome on Linux", true);
    }

    @Test
    void routineEventsAreNotStoredByDefault() {
        publisher(false).publish(event(EventType.LOGIN_SUCCESS));
        verify(port, never()).store(any());
    }

    @Test
    void routineEventsAreStoredWithSeverityZeroWhenLevelZeroIsOn() {
        publisher(true).publish(event(EventType.LOGIN_SUCCESS));
        ArgumentCaptor<AuthNotification> c = ArgumentCaptor.forClass(AuthNotification.class);
        verify(port).store(c.capture());
        assertThat(c.getValue().getSeverity()).isEqualTo("ZERO");
    }

    @Test
    void importantEventsAreStoredWithTheirSeverity() {
        DbNotificationEventPublisher p = publisher(false);
        p.publish(event(EventType.PASSWORD_CHANGED));
        p.publish(event(EventType.PIN_CHANGED));
        p.publish(event(EventType.SESSION_REVOKED));

        ArgumentCaptor<AuthNotification> c = ArgumentCaptor.forClass(AuthNotification.class);
        verify(port, org.mockito.Mockito.times(3)).store(c.capture());
        assertThat(c.getAllValues()).extracting(AuthNotification::getEventType, AuthNotification::getSeverity)
                .containsExactly(
                        org.assertj.core.groups.Tuple.tuple("PASSWORD_CHANGED", "CRITICAL"),
                        org.assertj.core.groups.Tuple.tuple("PIN_CHANGED", "MEDIUM"),
                        org.assertj.core.groups.Tuple.tuple("SESSION_REVOKED", "LOW"));
    }

    @Test
    void anOverriddenRatingIsWhatGetsStored() {
        DbNotificationEventPublisher p = new DbNotificationEventPublisher(port, mock(SessionStore.class), Runnable::run,
                new NotificationFilter(new EventSeverityPolicy(Map.of(EventType.PIN_CHANGED, EventSeverity.CRITICAL)), false));
        p.publish(event(EventType.PIN_CHANGED));
        ArgumentCaptor<AuthNotification> c = ArgumentCaptor.forClass(AuthNotification.class);
        verify(port).store(c.capture());
        assertThat(c.getValue().getSeverity()).isEqualTo("CRITICAL");
    }

    @Test
    void everyEventTheLibraryPublishesHasUserFacingText() {
        // If an event is rated LOW or above but has no message it would be silently dropped — guard against that.
        for (EventType t : new EventType[]{EventType.PASSWORD_CHANGED, EventType.PASSWORD_SET, EventType.PASSWORD_RESET_REQUESTED,
                EventType.PASSWORD_RESET_COMPLETE, EventType.PIN_SET, EventType.PIN_CHANGED, EventType.PROFILE_CHANGED,
                EventType.MFA_ENROLLED, EventType.MFA_REMOVED, EventType.BACKUP_CODES_REGENERATED, EventType.SESSION_REVOKED,
                EventType.OTHER_SESSIONS_REVOKED, EventType.USER_CREATED, EventType.API_KEY_CREATED, EventType.API_KEY_REVOKED,
                EventType.API_KEY_RATE_ANOMALY, EventType.POLICY_PUBLISHED, EventType.POLICY_DISABLED,
                EventType.OAUTH_CLIENT_CREATED, EventType.OAUTH_CLIENT_DEACTIVATED, EventType.SUBSCRIPTION_LIMIT_REACHED,
                EventType.ACCOUNT_LOCKED, EventType.NEW_DEVICE_LOGIN, EventType.USER_SUSPENDED, EventType.REFRESH_TOKEN_REUSE_DETECTED}) {
            assertThat(NotificationMessageBuilder.buildMessage(t, Map.of())).as(t.name()).isNotBlank();
        }
    }

    @Test
    void theRateAnomalyMessageSaysHowManyCalls() {
        assertThat(NotificationMessageBuilder.buildMessage(EventType.API_KEY_RATE_ANOMALY, Map.of("callsPerMinute", "1432")))
                .contains("1432").contains("revoke");
    }

    @Test
    void routineEventsHaveNoMessageNoise() {
        assertThat(NotificationMessageBuilder.buildMessage(EventType.API_KEY_USED, Map.of())).isNull();
        assertThat(NotificationMessageBuilder.buildMessage(EventType.TOKEN_REFRESH, Map.of())).isNull();
    }

    @Test
    void theNewDeviceMessageSaysWhichDeviceAndRoughlyWhereAndWhatToDo() {
        String text = NotificationMessageBuilder.buildMessage(EventType.NEW_DEVICE_LOGIN,
                Map.of("device", "Windows 10/11 — Chrome", "location", "Pune, Maharashtra, India"));
        assertThat(text).contains("Windows 10/11 — Chrome").contains("near Pune, Maharashtra, India").contains("change your password");
        // no location known: still a sensible sentence, no dangling "near"
        assertThat(NotificationMessageBuilder.buildMessage(EventType.NEW_DEVICE_LOGIN, Map.of("device", "iPhone — Mobile Safari")))
                .contains("iPhone — Mobile Safari").doesNotContain("near");
        assertThat(NotificationMessageBuilder.buildMessage(EventType.NEW_DEVICE_LOGIN, Map.of())).contains("a new device");
    }
}
