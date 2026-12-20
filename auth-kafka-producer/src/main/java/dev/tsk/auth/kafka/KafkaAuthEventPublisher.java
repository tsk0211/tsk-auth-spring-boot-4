package dev.tsk.auth.kafka;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.events.TskBrokerAuthEventPublisher;
import org.springframework.kafka.core.KafkaTemplate;

/**
 * The Kafka publisher: a {@link TskBrokerAuthEventPublisher} over a {@link TskKafkaEventSender}.
 *
 * Message key: the user id — routes all events for one user to the same partition, keeping a user's events in order.
 * Serialization: JSON ({@link dev.tsk.auth.events.TskAuthEventMessage}) through a StringSerializer.
 *
 * Retry + DLQ: configured at the consumer side ({@link TskKafkaAuthEventListener} uses retry topics and a dead-letter
 * topic). The producer is fire-and-forget; failures are logged.
 */
public class KafkaAuthEventPublisher extends TskBrokerAuthEventPublisher {

    public KafkaAuthEventPublisher(KafkaTemplate<String, String> kafka,
                                   ObjectMapper objectMapper,
                                   String topic,
                                   String source) {
        super(new TskKafkaEventSender(kafka, topic), objectMapper, source);
    }
}
