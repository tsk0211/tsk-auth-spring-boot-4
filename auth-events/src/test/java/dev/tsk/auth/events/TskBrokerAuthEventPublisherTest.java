package dev.tsk.auth.events;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.core.id.IdAssigner;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.time.Instant;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class TskBrokerAuthEventPublisherTest {

    private final TskEventSender sender = mock(TskEventSender.class);
    private final ObjectMapper   mapper = TskEventJson.forEvents(new ObjectMapper());
    private final TskBrokerAuthEventPublisher publisher = new TskBrokerAuthEventPublisher(sender, mapper, "tsk-auth:test");

    private static AuthEvent login(String userId) {
        return new AuthEvent(EventType.LOGIN_SUCCESS, userId, "password", "10.0.0.7", "Firefox",
                true, Instant.parse("2026-12-18T10:00:00Z"), Map.of("tenant", "acme"));
    }

    @Test
    void theEventIsBuiltWrittenAsJsonAndHandedToTheSender() throws Exception {
        when(sender.name()).thenReturn("test");
        publisher.setIds(IdAssigner.withDefaults());

        publisher.publish(login("user-42"));

        ArgumentCaptor<TskAuthEventMessage> message = ArgumentCaptor.forClass(TskAuthEventMessage.class);
        ArgumentCaptor<String> json = ArgumentCaptor.forClass(String.class);
        verify(sender).send(message.capture(), json.capture());
        JsonNode body = mapper.readTree(json.getValue());
        assertThat(body.get("eventId").asText()).isEqualTo(message.getValue().eventId()).isNotBlank();
        assertThat(body.get("eventType").asText()).isEqualTo("LOGIN_SUCCESS");
        assertThat(body.get("timestamp").asText()).as("dates as ISO strings").isEqualTo("2026-12-18T10:00:00Z");
        assertThat(body.get("source").asText()).isEqualTo("tsk-auth:test");
        assertThat(publisher.sender()).isSameAs(sender);
    }

    @Test
    void aNullEventIsIgnored() {
        publisher.publish(null);

        verify(sender, never()).send(any(), anyString());
    }

    @Test
    void anEventThatCannotBeWrittenIsDroppedWithoutReachingTheBroker() throws Exception {
        ObjectMapper broken = mock(ObjectMapper.class);
        when(broken.writeValueAsString(any())).thenThrow(new JsonProcessingException("boom") { });
        when(sender.name()).thenReturn("test");

        assertThatCode(() -> new TskBrokerAuthEventPublisher(sender, broken, "s").publish(login("user-42")))
                .doesNotThrowAnyException();
        verify(sender, never()).send(any(), anyString());
    }

    @Test
    void aBrokerFailureNeverReachesTheAuthFlow() {
        when(sender.name()).thenReturn("test");
        doThrow(new IllegalStateException("connection refused")).when(sender).send(any(), anyString());

        assertThatCode(() -> publisher.publish(login(null))).doesNotThrowAnyException();
    }
}
