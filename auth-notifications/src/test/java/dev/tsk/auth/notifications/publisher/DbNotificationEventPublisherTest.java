package dev.tsk.auth.notifications.publisher;

import dev.tsk.auth.core.model.AuthNotification;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.core.port.NotificationPort;
import dev.tsk.auth.core.port.SessionStore;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

class DbNotificationEventPublisherTest {

    private final NotificationPort notificationPort = mock(NotificationPort.class);
    private final SessionStore sessionStore = mock(SessionStore.class);
    // Same-thread executor — publish() completes its work synchronously in the test,
    // no race with the real implementation's background worker thread.
    private final DbNotificationEventPublisher publisher =
            new DbNotificationEventPublisher(notificationPort, sessionStore, Runnable::run);

    @Test
    void storesNotificationForRecognizedEventType() {
        AuthEvent event = AuthEvent.of(EventType.LOGIN_SUCCESS, "user-1", "local",
                "1.2.3.4", "Chrome on Windows", true);

        publisher.publish(event);

        ArgumentCaptor<AuthNotification> captor = ArgumentCaptor.forClass(AuthNotification.class);
        verify(notificationPort).store(captor.capture());
        AuthNotification stored = captor.getValue();
        assertEquals("user-1", stored.getUserId());
        assertEquals("LOGIN_SUCCESS", stored.getEventType());
        assertNotNull(stored.getId());
        assertNotNull(stored.getEventId());
        assertTrue(stored.getMessage().contains("Chrome on Windows"));
    }

    @Test
    void skipsStorageForEventTypeWithNoMessage() {
        AuthEvent event = AuthEvent.of(EventType.LOGIN_FAILURE, "user-1", "local", null, null, false);

        publisher.publish(event);

        verify(notificationPort, never()).store(any());
    }

    @Test
    void revokesSessionsOnUserSuspended() {
        AuthEvent event = AuthEvent.of(EventType.USER_SUSPENDED, "user-2", null, null, null, true);

        publisher.publish(event);

        verify(notificationPort).store(any());
        verify(sessionStore).revokeAllByUserId("user-2");
    }

    @Test
    void doesNotRevokeSessionsForOtherEventTypes() {
        AuthEvent event = AuthEvent.of(EventType.LOGIN_SUCCESS, "user-3", "local", null, null, true);

        publisher.publish(event);

        verify(sessionStore, never()).revokeAllByUserId(any());
    }

    @Test
    void neverPropagatesStorageFailure() {
        AuthEvent event = AuthEvent.of(EventType.LOGIN_SUCCESS, "user-4", "local", null, null, true);
        doThrow(new RuntimeException("db down")).when(notificationPort).store(any());

        assertDoesNotThrow(() -> publisher.publish(event));
    }

    @Test
    void eachPublishGetsAFreshEventId() {
        AuthEvent event = AuthEvent.of(EventType.LOGIN_SUCCESS, "user-5", "local", null, null, true);

        publisher.publish(event);
        publisher.publish(event);

        ArgumentCaptor<AuthNotification> captor = ArgumentCaptor.forClass(AuthNotification.class);
        verify(notificationPort, org.mockito.Mockito.times(2)).store(captor.capture());
        assertNotEquals(captor.getAllValues().get(0).getEventId(), captor.getAllValues().get(1).getEventId());
    }
}
