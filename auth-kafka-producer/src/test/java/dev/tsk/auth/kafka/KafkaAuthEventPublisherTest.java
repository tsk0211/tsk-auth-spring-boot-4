package dev.tsk.auth.kafka;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import dev.tsk.auth.core.id.IdAssigner;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import org.apache.kafka.clients.producer.RecordMetadata;
import org.apache.kafka.common.TopicPartition;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.kafka.support.SendResult;

import java.time.Instant;
import java.util.Map;
import java.util.concurrent.CompletableFuture;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class KafkaAuthEventPublisherTest {

    private static final String TOPIC = "auth-events";

    @SuppressWarnings("unchecked")
    private final KafkaTemplate<String, String> kafka = mock(KafkaTemplate.class);

    private final ObjectMapper mapper = new ObjectMapper()
            .registerModule(new JavaTimeModule())
            .disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS);

    private final KafkaAuthEventPublisher publisher = new KafkaAuthEventPublisher(kafka, mapper, TOPIC, "tsk-auth:test");

    private static AuthEvent login(String userId) {
        return new AuthEvent(EventType.LOGIN_SUCCESS, userId, "password", "10.0.0.7", "Firefox",
                true, Instant.parse("2026-12-18T10:00:00Z"), Map.of("tenant", "acme"));
    }

    @SuppressWarnings("unchecked")
    private static CompletableFuture<SendResult<String, String>> sent() {
        SendResult<String, String> result = mock(SendResult.class);
        when(result.getRecordMetadata()).thenReturn(new RecordMetadata(new TopicPartition(TOPIC, 2), 7L, 0, 0L, 0, 0));
        return CompletableFuture.completedFuture(result);
    }

    private String sentJson(String key) {
        ArgumentCaptor<String> json = ArgumentCaptor.forClass(String.class);
        verify(kafka).send(eq(TOPIC), eq(key), json.capture());
        return json.getValue();
    }

    @Test
    void anEventIsSentAsJsonKeyedByTheUser() throws Exception {
        CompletableFuture<SendResult<String, String>> sent = sent();
        when(kafka.send(anyString(), anyString(), anyString())).thenReturn(sent);

        publisher.publish(login("user-42"));

        JsonNode json = mapper.readTree(sentJson("user-42"));
        assertThat(json.get("eventId").asText()).isNotBlank();
        assertThat(json.get("eventType").asText()).isEqualTo("LOGIN_SUCCESS");
        assertThat(json.get("aggregateId").asText()).isEqualTo("user-42");
        assertThat(json.get("aggregateType").asText()).isEqualTo("User");
        assertThat(json.get("timestamp").asText()).isEqualTo("2026-12-18T10:00:00Z");
        assertThat(json.get("source").asText()).isEqualTo("tsk-auth:test");
        assertThat(json.get("version").asText()).isEqualTo("1.0");
        assertThat(json.get("metadata").get("tenant").asText()).isEqualTo("acme");
    }

    @Test
    void anEventWithoutAUserIsKeyedByItsEventId() throws Exception {
        CompletableFuture<SendResult<String, String>> sent = sent();
        when(kafka.send(anyString(), anyString(), anyString())).thenReturn(sent);
        publisher.setIds(IdAssigner.withDefaults());

        publisher.publish(login(null));

        ArgumentCaptor<String> key = ArgumentCaptor.forClass(String.class);
        ArgumentCaptor<String> json = ArgumentCaptor.forClass(String.class);
        verify(kafka).send(eq(TOPIC), key.capture(), json.capture());
        assertThat(key.getValue()).isNotBlank().isEqualTo(mapper.readTree(json.getValue()).get("eventId").asText());
    }

    @Test
    void aNullEventIsIgnored() {
        publisher.publish(null);

        verifyNoInteractions(kafka);
    }

    @Test
    void anEventThatCannotBeSerializedIsDroppedWithoutReachingKafka() throws Exception {
        ObjectMapper broken = mock(ObjectMapper.class);
        when(broken.writeValueAsString(any())).thenThrow(new JsonProcessingException("boom") { });
        KafkaAuthEventPublisher withBrokenMapper = new KafkaAuthEventPublisher(kafka, broken, TOPIC, "tsk-auth:test");

        assertThatCode(() -> withBrokenMapper.publish(login("user-42"))).doesNotThrowAnyException();
        verifyNoInteractions(kafka);
    }

    @Test
    void aSendThatFailsLaterIsLoggedAndNeverReachesTheCaller() {
        when(kafka.send(anyString(), anyString(), anyString()))
                .thenReturn(CompletableFuture.failedFuture(new IllegalStateException("broker down")));

        assertThatCode(() -> publisher.publish(login("user-42"))).doesNotThrowAnyException();
        verify(kafka).send(eq(TOPIC), eq("user-42"), anyString());
    }

    @Test
    void aSendThatThrowsAtOnceNeverBreaksTheAuthFlow() {
        when(kafka.send(anyString(), anyString(), anyString())).thenThrow(new IllegalStateException("buffer full"));

        assertThatCode(() -> publisher.publish(login("user-42"))).doesNotThrowAnyException();
    }
}
