package dev.tsk.auth.events;

import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.time.Instant;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class TskAuthEventMessageTest {

    private static final Instant AT = Instant.parse("2026-12-18T10:00:00Z");

    @Test
    void everyFieldOfTheAuthEventIsCarriedOver() {
        AuthEvent event = new AuthEvent(EventType.LOGIN_FAILURE, "user-42", "password", "10.0.0.7", "Firefox",
                false, AT, Map.of("reason", "bad-password"));

        TskAuthEventMessage message = TskAuthEventMessage.from(event, "tsk-auth:app", "evt-1");

        assertThat(message.eventId()).isEqualTo("evt-1");
        assertThat(message.eventType()).isEqualTo("LOGIN_FAILURE");
        assertThat(message.aggregateId()).isEqualTo("user-42");
        assertThat(message.aggregateType()).isEqualTo("User");
        assertThat(message.timestamp()).isEqualTo(AT);
        assertThat(message.source()).isEqualTo("tsk-auth:app");
        assertThat(message.version()).isEqualTo(TskAuthEventMessage.SCHEMA_VERSION);
        assertThat(message.metadata()).containsExactlyInAnyOrderEntriesOf(Map.of(
                "provider", "password", "ipAddress", "10.0.0.7", "deviceInfo", "Firefox",
                "success", false, "reason", "bad-password"));
    }

    @Test
    void missingOptionalFieldsAreLeftOutOfTheMetadata() {
        AuthEvent event = new AuthEvent(EventType.LOGOUT, "user-42", null, null, null, true, AT, null);

        assertThat(TskAuthEventMessage.from(event, "tsk-auth", "evt-2").metadata())
                .containsExactlyEntriesOf(Map.of("success", true));
    }

    @ParameterizedTest
    @CsvSource({
            "API_KEY_CREATED, ApiKey",
            "SUBSCRIPTION_RENEWED, Subscription",
            "ROLE_ASSIGNED, Role",
            "PERMISSION_REVOKED, Role",
            "SESSION_REVOKED, Session",
            "LOGIN_SUCCESS, User"
    })
    void theAggregateTypeFollowsTheEventType(EventType type, String aggregateType) {
        AuthEvent event = new AuthEvent(type, "user-42", null, null, null, true, AT, Map.of());

        assertThat(TskAuthEventMessage.from(event, "tsk-auth", "evt-3").aggregateType()).isEqualTo(aggregateType);
    }

    @Test
    void theKeyIsTheUserOrTheEventIdForPlatformEvents() {
        AuthEvent forUser = new AuthEvent(EventType.LOGOUT, "user-42", null, null, null, true, AT, Map.of());
        AuthEvent platform = new AuthEvent(EventType.LOGOUT, null, null, null, null, true, AT, Map.of());

        assertThat(TskAuthEventMessage.keyOf(TskAuthEventMessage.from(forUser, "s", "evt-4"))).isEqualTo("user-42");
        assertThat(TskAuthEventMessage.keyOf(TskAuthEventMessage.from(platform, "s", "evt-5"))).isEqualTo("evt-5");
    }
}
