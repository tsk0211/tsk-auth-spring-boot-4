package dev.tsk.auth.kafka;

import dev.tsk.auth.events.TskAuthEventDispatcher;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.kafka.annotation.KafkaListener;

/**
 * Consumes the auth-events topic when spring-kafka is on the classpath and something handles the events (the
 * {@link TskAuthEventDispatcher} exists). Switch it off with tsk.auth.kafka.consumer.enabled=false; replace it by
 * registering your own {@link TskKafkaAuthEventListener} bean.
 */
@AutoConfiguration(afterName = "dev.tsk.auth.events.TskEventsAutoConfiguration")
@ConditionalOnClass(KafkaListener.class)
@ConditionalOnProperty(prefix = "tsk.auth.kafka.consumer", name = "enabled", havingValue = "true", matchIfMissing = true)
public class KafkaConsumerAutoConfiguration {

    @Bean
    @ConditionalOnBean(TskAuthEventDispatcher.class)
    @ConditionalOnMissingBean(TskKafkaAuthEventListener.class)
    public TskKafkaAuthEventListener tskKafkaAuthEventListener(TskAuthEventDispatcher dispatcher) {
        return new TskKafkaAuthEventListener(dispatcher);
    }
}
