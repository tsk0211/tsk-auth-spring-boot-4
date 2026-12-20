package dev.tsk.auth.kafka;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.events.TskEventJson;
import org.apache.kafka.clients.producer.ProducerConfig;
import org.apache.kafka.common.serialization.StringSerializer;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.kafka.core.DefaultKafkaProducerFactory;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.kafka.core.ProducerFactory;

import java.util.Map;

/**
 * Registers the Kafka event publisher when:
 *   1. tsk.auth.kafka.enabled=true
 *   2. spring-kafka is on the classpath
 *
 * This bean replaces the default NoOpAuthEventPublisher, routing ALL auth lifecycle
 * events to the configured Kafka topic.
 *
 * The KafkaTemplate is registered separately so consuming apps can reuse it if they
 * already have one — they just provide their own @Bean KafkaTemplate<String,String>.
 */
// Before the core: it registers a no-op AuthEventPublisher when none exists yet, and by name order it would otherwise
// run first, so this publisher backed off and nothing ever reached Kafka.
@AutoConfiguration(beforeName = "dev.tsk.auth.autoconfigure.AuthAutoConfiguration")
@ConditionalOnClass(KafkaTemplate.class)
@ConditionalOnProperty(prefix = "tsk.auth.kafka", name = "enabled", havingValue = "true")
public class KafkaProducerAutoConfiguration {

    @Value("${tsk.auth.kafka.bootstrap-servers:localhost:9092}")
    private String bootstrapServers;

    @Value("${tsk.auth.kafka.topic:auth-events}")
    private String topic;

    @Value("${spring.application.name:tsk-auth}")
    private String appName;

    @Bean
    @ConditionalOnMissingBean(name = "tskAuthKafkaProducerFactory")
    public ProducerFactory<String, String> tskAuthKafkaProducerFactory() {
        return new DefaultKafkaProducerFactory<>(Map.of(
                ProducerConfig.BOOTSTRAP_SERVERS_CONFIG,    bootstrapServers,
                ProducerConfig.KEY_SERIALIZER_CLASS_CONFIG,  StringSerializer.class,
                ProducerConfig.VALUE_SERIALIZER_CLASS_CONFIG, StringSerializer.class,
                // Idempotent producer — exactly-once delivery within a single producer session
                ProducerConfig.ENABLE_IDEMPOTENCE_CONFIG,   true,
                ProducerConfig.ACKS_CONFIG,                 "all",
                ProducerConfig.RETRIES_CONFIG,              3,
                ProducerConfig.RETRY_BACKOFF_MS_CONFIG,     1_000,
                ProducerConfig.MAX_BLOCK_MS_CONFIG,         5_000   // fail fast if broker unreachable
        ));
    }

    @Bean
    @ConditionalOnMissingBean(name = "tskAuthKafkaTemplate")
    public KafkaTemplate<String, String> tskAuthKafkaTemplate(
            ProducerFactory<String, String> tskAuthKafkaProducerFactory) {
        return new KafkaTemplate<>(tskAuthKafkaProducerFactory);
    }

    @Bean
    @ConditionalOnMissingBean(AuthEventPublisher.class)
    public AuthEventPublisher kafkaAuthEventPublisher(
            KafkaTemplate<String, String> tskAuthKafkaTemplate,
            ObjectMapper objectMapper) {
        // A copy of the application's ObjectMapper, so java.time types serialize as ISO strings in the events without
        // changing how the application's own mapper writes dates (this used to change the shared mapper in place).
        return new KafkaAuthEventPublisher(tskAuthKafkaTemplate, TskEventJson.forEvents(objectMapper), topic,
                "tsk-auth:" + appName);
    }
}
