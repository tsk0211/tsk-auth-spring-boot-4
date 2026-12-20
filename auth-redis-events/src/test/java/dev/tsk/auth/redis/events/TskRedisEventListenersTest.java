package dev.tsk.auth.redis.events;

import dev.tsk.auth.events.TskAuthEventDispatcher;
import dev.tsk.auth.events.TskEventDeliveryException;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.connection.DefaultMessage;
import org.springframework.data.redis.connection.stream.MapRecord;
import org.springframework.data.redis.connection.stream.RecordId;
import org.springframework.data.redis.connection.stream.StreamRecords;
import org.springframework.data.redis.core.StreamOperations;
import org.springframework.data.redis.core.StringRedisTemplate;

import java.nio.charset.StandardCharsets;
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

class TskRedisEventListenersTest {

    private final TskAuthEventDispatcher dispatcher = mock(TskAuthEventDispatcher.class);
    private final StringRedisTemplate    redis      = mock(StringRedisTemplate.class);
    @SuppressWarnings("unchecked")
    private final StreamOperations<String, Object, Object> streams = mock(StreamOperations.class);

    private TskRedisStreamEventListener streamListener() {
        return new TskRedisStreamEventListener(redis, dispatcher, "tsk:auth:events", "group", "app-1");
    }

    private static MapRecord<String, String, String> entry(String json) {
        return StreamRecords.newRecord().in("tsk:auth:events").withId(RecordId.of("1-0"))
                .ofMap(Map.of("key", "user-42", "event", json));
    }

    @Test
    void aStreamEntryIsAcknowledgedOnceProcessed() {
        when(redis.opsForStream()).thenReturn(streams);

        streamListener().process(entry("{json}"));

        verify(dispatcher).dispatch("{json}");
        verify(streams).acknowledge("tsk:auth:events", "group", RecordId.of("1-0"));
    }

    @Test
    void aStreamEntryThatFailsStaysPending() {
        when(redis.opsForStream()).thenReturn(streams);
        doThrow(new TskEventDeliveryException("failed", null)).when(dispatcher).dispatch(anyString());

        assertThatCode(() -> streamListener().process(entry("{json}"))).doesNotThrowAnyException();

        verify(streams, never()).acknowledge(anyString(), anyString(), any(RecordId[].class));
    }

    @Test
    void withoutAConnectionTheStreamListenerDoesNotStart() {
        TskRedisStreamEventListener listener = streamListener();

        listener.start();

        assertThat(listener.isRunning()).isFalse();
        listener.stop();
    }

    @Test
    void aPubSubMessageGoesToTheDispatcherAndAFailureIsOnlyLogged() {
        TskRedisPubSubEventListener listener = new TskRedisPubSubEventListener(dispatcher);
        byte[] channel = "tsk:auth:events".getBytes(StandardCharsets.UTF_8);

        listener.onMessage(new DefaultMessage(channel, "{json}".getBytes(StandardCharsets.UTF_8)), null);
        verify(dispatcher).dispatch("{json}");

        doThrow(new TskEventDeliveryException("failed", null)).when(dispatcher).dispatch("bad");
        assertThatCode(() -> listener.onMessage(new DefaultMessage(channel, "bad".getBytes(StandardCharsets.UTF_8)), null))
                .doesNotThrowAnyException();
    }
}
