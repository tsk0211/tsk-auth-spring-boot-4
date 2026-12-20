package dev.tsk.auth.notifications.listener;

import dev.tsk.auth.core.model.AuthNotification;
import dev.tsk.auth.core.port.NotificationPort;
import dev.tsk.auth.core.port.SessionStore;
import dev.tsk.auth.events.TskAuthEventMessage;
import dev.tsk.auth.notifications.support.NotificationFilter;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.time.Instant;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

class TskNotificationEventHandlerTest {

    private final NotificationPort notifications = mock(NotificationPort.class);
    private final SessionStore     sessions      = mock(SessionStore.class);
    private final TskNotificationEventHandler handler =
            new TskNotificationEventHandler(notifications, sessions, NotificationFilter.admitAll());

    private static TskAuthEventMessage event(String type, String userId, Instant at) {
        return new TskAuthEventMessage("evt-1", type, userId, "User", at, "tsk-auth:test", "1.0",
                Map.of("ipAddress", "10.0.0.7", "success", true));
    }

    @Test
    void aBrokerEventIsStoredAsANotification() {
        Instant at = Instant.parse("2026-12-18T10:00:00Z");

        handler.handle(event("USER_SUSPENDED", "user-42", at));

        ArgumentCaptor<AuthNotification> stored = ArgumentCaptor.forClass(AuthNotification.class);
        verify(notifications).store(stored.capture());
        AuthNotification n = stored.getValue();
        assertThat(n.getEventId()).isEqualTo("evt-1");
        assertThat(n.getUserId()).isEqualTo("user-42");
        assertThat(n.getEventType()).isEqualTo("USER_SUSPENDED");
        assertThat(n.getMessage()).isNotBlank();
        assertThat(n.getSeverity()).isNotBlank();
        assertThat(n.getCreatedAt()).isEqualTo(at);
        assertThat(n.getMetadata()).containsEntry("source", "tsk-auth:test").containsEntry("version", "1.0")
                .containsEntry("ipAddress", "10.0.0.7");
    }

    @Test
    void aSuspendedUserLosesEverySession() {
        handler.handle(event("USER_SUSPENDED", "user-42", Instant.now()));

        verify(sessions).revokeAllByUserId("user-42");
    }

    @Test
    void anEventWithoutATimeIsStampedNow() {
        Instant before = Instant.now();

        handler.handle(event("USER_SUSPENDED", null, null));

        ArgumentCaptor<AuthNotification> stored = ArgumentCaptor.forClass(AuthNotification.class);
        verify(notifications).store(stored.capture());
        assertThat(stored.getValue().getCreatedAt()).isAfterOrEqualTo(before);
        verify(sessions, never()).revokeAllByUserId(anyString());
    }

    @Test
    void anUnknownOrMissingEventTypeIsSkipped() {
        handler.handle(event("FROM_A_NEWER_VERSION", "user-42", Instant.now()));
        handler.handle(event(null, "user-42", Instant.now()));

        verify(notifications, never()).store(any());
    }
}
