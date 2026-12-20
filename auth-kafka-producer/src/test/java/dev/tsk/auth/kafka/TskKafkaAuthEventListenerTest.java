package dev.tsk.auth.kafka;

import dev.tsk.auth.events.TskAuthEventDispatcher;
import dev.tsk.auth.events.TskEventDeliveryException;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

class TskKafkaAuthEventListenerTest {

    private final TskAuthEventDispatcher dispatcher = mock(TskAuthEventDispatcher.class);
    private final TskKafkaAuthEventListener listener = new TskKafkaAuthEventListener(dispatcher);

    @Test
    void eachRecordGoesToTheDispatcher() {
        listener.onMessage(new ConsumerRecord<>("auth-events", 0, 5L, "user-42", "{\"eventId\":\"e1\"}"));

        verify(dispatcher).dispatch("{\"eventId\":\"e1\"}");
    }

    @Test
    void aFailureIsRethrownSoTheRetryTopicsTakeOver() {
        TskEventDeliveryException failure = new TskEventDeliveryException("handler failed", new IllegalStateException());
        doThrow(failure).when(dispatcher).dispatch("bad");

        assertThatThrownBy(() -> listener.onMessage(new ConsumerRecord<>("auth-events", 0, 6L, "k", "bad")))
                .isSameAs(failure);
    }
}
