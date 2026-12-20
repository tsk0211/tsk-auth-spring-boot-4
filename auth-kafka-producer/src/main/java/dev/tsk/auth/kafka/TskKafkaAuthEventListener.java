package dev.tsk.auth.kafka;

import dev.tsk.auth.events.TskAuthEventDispatcher;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.kafka.annotation.RetryableTopic;
import org.springframework.kafka.retrytopic.TopicSuffixingStrategy;
import org.springframework.kafka.annotation.BackOff;

/**
 * Kafka consumer for the auth-events topic: hands every record to the {@link TskAuthEventDispatcher}, which runs each
 * {@link dev.tsk.auth.events.TskAuthEventHandler} (for example the notifications module's).
 *
 * Retry + DLQ: {@code @RetryableTopic} retries with exponential backoff and parks what still fails:
 *   - auth-events-retry-0, auth-events-retry-1 (backoff: 1s → 2s)
 *   - auth-events.DLT — events that exhausted retries (manual inspection / replay)
 */
public class TskKafkaAuthEventListener {

    private static final Logger log = LoggerFactory.getLogger(TskKafkaAuthEventListener.class);

    private final TskAuthEventDispatcher dispatcher;

    public TskKafkaAuthEventListener(TskAuthEventDispatcher dispatcher) {
        this.dispatcher = dispatcher;
    }

    @RetryableTopic(
            attempts = "3",
            backOff = @BackOff(delay = 1_000, multiplier = 2.0),
            topicSuffixingStrategy = TopicSuffixingStrategy.SUFFIX_WITH_INDEX_VALUE,
            dltTopicSuffix = ".DLT",
            include = Exception.class
    )
    @KafkaListener(topics = "${tsk.auth.kafka.topic:auth-events}",
                   groupId = "${tsk.auth.kafka.consumer.group-id:tsk-auth-notifications}")
    public void onMessage(ConsumerRecord<String, String> consumerRecord) {
        try {
            dispatcher.dispatch(consumerRecord.value());
        } catch (RuntimeException e) {
            log.error("[tsk-auth/kafka] Failed to process record offset={}: {}",
                    consumerRecord.offset(), e.getMessage(), e);
            throw e;   // the retry topics take it from here
        }
    }
}
