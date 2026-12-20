package dev.tsk.auth.notifications.support;

import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class NotificationMessageBuilderTest {

    @Test
    void returnsNullForEventTypesThatShouldNotNotify() {
        assertNull(NotificationMessageBuilder.buildMessage(EventType.LOGIN_FAILURE, Map.of()));
        assertNull(NotificationMessageBuilder.buildMessage(EventType.USER_DELETED, Map.of()));
    }

    @Test
    void returnsNullForUnmappedEventType() {
        // LOGOUT has no case in the switch — falls through to `default -> null`
        assertNull(NotificationMessageBuilder.buildMessage(EventType.LOGOUT, Map.of()));
    }

    @Test
    void buildsLoginMessageWithDeviceAndIp() {
        String message = NotificationMessageBuilder.buildMessage(EventType.LOGIN_SUCCESS,
                Map.of("deviceInfo", "Chrome on Windows", "ipAddress", "1.2.3.4"));
        assertTrue(message.contains("Chrome on Windows"));
        assertTrue(message.contains("1.2.3.4"));
    }

    @Test
    void buildsLoginMessageWithNoMetadata() {
        String message = NotificationMessageBuilder.buildMessage(EventType.LOGIN_SUCCESS, Map.of());
        assertEquals("A new sign-in to your account was detected.", message);
    }

    @Test
    void handlesNullMetadataMap() {
        String message = NotificationMessageBuilder.buildMessage(EventType.LOGIN_SUCCESS, null);
        assertEquals("A new sign-in to your account was detected.", message);
    }

    @Test
    void buildsUserSuspendedMessage() {
        assertEquals("Your account has been suspended. Please contact support.",
                NotificationMessageBuilder.buildMessage(EventType.USER_SUSPENDED, Map.of()));
    }
}
