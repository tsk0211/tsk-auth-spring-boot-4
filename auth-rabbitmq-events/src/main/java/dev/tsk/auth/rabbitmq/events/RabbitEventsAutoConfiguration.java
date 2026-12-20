package dev.tsk.auth.rabbitmq.events;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.events.TskBrokerAuthEventPublisher;
import dev.tsk.auth.events.TskEventJson;
import dev.tsk.auth.events.TskEventSender;
import org.springframework.amqp.core.TopicExchange;
import org.springframework.amqp.rabbit.core.RabbitTemplate;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;

/**
 * Publishes auth events to RabbitMQ when tsk.auth.rabbitmq.enabled=true and a RabbitTemplate exists (Spring Boot
 * registers one with spring-boot-starter-amqp). Declares the durable topic exchange
 * (tsk.auth.rabbitmq.exchange, default tsk.auth.events) and replaces the core's no-op publisher, like the Kafka module
 * does. Register your own {@code tskAuthRabbitEventSender} or AuthEventPublisher bean to replace either part.
 */
// Before the core (it registers a no-op AuthEventPublisher when none exists yet); after Spring Boot's RabbitMQ
// configuration (Boot 3 and Boot 4 names), which provides the RabbitTemplate.
@AutoConfiguration(beforeName = "dev.tsk.auth.autoconfigure.AuthAutoConfiguration", afterName = {
        "org.springframework.boot.autoconfigure.amqp.RabbitAutoConfiguration",
        "org.springframework.boot.amqp.autoconfigure.RabbitAutoConfiguration"})
@ConditionalOnClass(RabbitTemplate.class)
@ConditionalOnProperty(prefix = "tsk.auth.rabbitmq", name = "enabled", havingValue = "true")
public class RabbitEventsAutoConfiguration {

    @Value("${tsk.auth.rabbitmq.exchange:tsk.auth.events}")
    private String exchange;

    @Value("${spring.application.name:tsk-auth}")
    private String appName;

    @Bean
    @ConditionalOnMissingBean(name = "tskAuthEventsExchange")
    public TopicExchange tskAuthEventsExchange() {
        return new TopicExchange(exchange, true, false);
    }

    @Bean
    @ConditionalOnBean(RabbitTemplate.class)
    @ConditionalOnMissingBean(name = "tskAuthRabbitEventSender")
    public TskEventSender tskAuthRabbitEventSender(RabbitTemplate rabbit) {
        return new TskRabbitEventSender(rabbit, exchange);
    }

    @Bean
    @ConditionalOnBean(name = "tskAuthRabbitEventSender")
    @ConditionalOnMissingBean(AuthEventPublisher.class)
    public AuthEventPublisher rabbitAuthEventPublisher(TskEventSender tskAuthRabbitEventSender,
                                                       ObjectProvider<ObjectMapper> objectMapper) {
        return new TskBrokerAuthEventPublisher(tskAuthRabbitEventSender,
                TskEventJson.forEvents(objectMapper.getIfAvailable(ObjectMapper::new)), "tsk-auth:" + appName);
    }
}
