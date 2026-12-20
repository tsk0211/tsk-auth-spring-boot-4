package dev.tsk.auth.redis.events;

import dev.tsk.auth.events.TskAuthEventMessage;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.data.redis.connection.stream.MapRecord;
import org.springframework.data.redis.core.StreamOperations;
import org.springframework.data.redis.core.StringRedisTemplate;

import java.time.Instant;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class TskRedisEventSendersTest {

    private final StringRedisTemplate redis = mock(StringRedisTemplate.class);
    @SuppressWarnings("unchecked")
    private final StreamOperations<String, Object, Object> streams = mock(StreamOperations.class);

    private static final TskAuthEventMessage EVENT = new TskAuthEventMessage("evt-1", "LOGIN_SUCCESS", "user-42",
            "User", Instant.parse("2026-12-18T10:00:00Z"), "tsk-auth:test", "1.0", Map.of());

    @Test
    @SuppressWarnings({"unchecked", "rawtypes"})
    void theStreamSenderAddsOneEntryAndTrimsTheStream() {
        when(redis.opsForStream()).thenReturn(streams);
        TskRedisStreamEventSender sender = new TskRedisStreamEventSender(redis, "tsk:auth:events", 1000);

        sender.send(EVENT, "{json}");

        ArgumentCaptor<MapRecord> entry = ArgumentCaptor.forClass(MapRecord.class);
        verify(streams).add(entry.capture());
        assertThat(entry.getValue().getStream()).isEqualTo("tsk:auth:events");
        assertThat((Map<Object, Object>) entry.getValue().getValue())
                .containsEntry("key", "user-42").containsEntry("event", "{json}");
        verify(streams).trim("tsk:auth:events", 1000, true);
        assertThat(sender.name()).isEqualTo("redis-stream");
    }

    @Test
    void aZeroMaxLengthKeepsEveryEntry() {
        when(redis.opsForStream()).thenReturn(streams);

        new TskRedisStreamEventSender(redis, "tsk:auth:events", 0).send(EVENT, "{json}");

        verify(streams, never()).trim(anyString(), anyLong(), anyBoolean());
        verify(streams).add(any(MapRecord.class));
    }

    @Test
    void thePubSubSenderPublishesOnTheChannel() {
        TskRedisPubSubEventSender sender = new TskRedisPubSubEventSender(redis, "tsk:auth:events");

        sender.send(EVENT, "{json}");

        verify(redis).convertAndSend("tsk:auth:events", "{json}");
        assertThat(sender.name()).isEqualTo("redis-pubsub");
    }
}
