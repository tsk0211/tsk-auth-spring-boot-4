package dev.tsk.auth.kafka;

import dev.tsk.auth.events.TskAuthEventMessage;
import dev.tsk.auth.events.TskEventSender;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.kafka.core.KafkaTemplate;

/**
 * {@link TskEventSender} for Kafka: one record per event on the configured topic, keyed by the user id so one user's
 * events land on the same partition and stay in order. Sending is asynchronous; a failed delivery is logged.
 */
public class TskKafkaEventSender implements TskEventSender {

    private static final Logger log = LoggerFactory.getLogger(TskKafkaEventSender.class);

    private final KafkaTemplate<String, String> kafka;
    private final String                        topic;

    public TskKafkaEventSender(KafkaTemplate<String, String> kafka, String topic) {
        this.kafka = kafka;
        this.topic = topic;
    }

    @Override
    public String name() {
        return "kafka";
    }

    @Override
    public void send(TskAuthEventMessage message, String json) {
        String key = TskAuthEventMessage.keyOf(message);
        kafka.send(topic, key, json).whenComplete((result, ex) -> {
            if (ex != null) {
                log.error("[tsk-auth/kafka] Failed to publish {} event for key {}: {}",
                        message.eventType(), key, ex.getMessage());
            } else {
                log.debug("[tsk-auth/kafka] Published {} → topic={} partition={} offset={}",
                        message.eventType(), topic,
                        result.getRecordMetadata().partition(),
                        result.getRecordMetadata().offset());
            }
        });
    }
}
