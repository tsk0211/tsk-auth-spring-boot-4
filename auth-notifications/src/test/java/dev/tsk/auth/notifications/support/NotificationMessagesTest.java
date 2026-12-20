package dev.tsk.auth.notifications.support;

import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** The wording of the messages that depend on what the event carried. */
class NotificationMessagesTest {

    private static String message(EventType type, Map<String, String> metadata) {
        return NotificationMessageBuilder.buildMessage(type, metadata);
    }

    @Test
    void aSignInNamesWhateverIsKnownAboutIt() {
        assertThat(message(EventType.LOGIN_SUCCESS, Map.of("deviceInfo", "Mac"))).isEqualTo("New sign-in detected from Mac.");
        assertThat(message(EventType.LOGIN_SUCCESS, Map.of("ipAddress", "1.2.3.4"))).isEqualTo("New sign-in detected from IP 1.2.3.4.");
    }

    @Test
    void aNewDeviceNamesTheDeviceAndPlaceWhenKnown() {
        assertThat(message(EventType.NEW_DEVICE_LOGIN, Map.of("device", "iPhone", "location", "Pune")))
                .startsWith("New sign-in to your account from iPhone near Pune.");
        assertThat(message(EventType.NEW_DEVICE_LOGIN, null)).startsWith("New sign-in to your account from a new device.");
    }

    @Test
    void sessionAndApiKeyMessagesFillInTheirDetails() {
        assertThat(message(EventType.SESSION_REVOKED, Map.of("deviceInfo", "Firefox"))).isEqualTo("A session on Firefox was signed out.");
        assertThat(message(EventType.SESSION_REVOKED, null)).isEqualTo("A session was signed out from your account.");
        assertThat(message(EventType.API_KEY_RATE_ANOMALY, Map.of("callsPerMinute", "4200"))).contains("made 4200 calls");
        assertThat(message(EventType.API_KEY_RATE_ANOMALY, Map.of())).contains("a very large number of calls");
    }

    @Test
    void lifecycleMessages() {
        assertThat(message(EventType.USER_RESTORED, null)).isEqualTo("Your account has been restored.");
        assertThat(message(EventType.USER_DEACTIVATED, null)).isEqualTo("Your account has been deactivated.");
        assertThat(message(EventType.USER_DELETED, null)).isNull();
    }
}
