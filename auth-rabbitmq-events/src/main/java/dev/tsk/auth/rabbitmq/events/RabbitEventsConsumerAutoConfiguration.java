package dev.tsk.auth.rabbitmq.events;

import dev.tsk.auth.events.TskAuthEventDispatcher;
import org.springframework.amqp.core.Binding;
import org.springframework.amqp.core.BindingBuilder;
import org.springframework.amqp.core.Declarables;
import org.springframework.amqp.core.Queue;
import org.springframework.amqp.core.QueueBuilder;
import org.springframework.amqp.core.TopicExchange;
import org.springframework.amqp.rabbit.connection.ConnectionFactory;
import org.springframework.amqp.rabbit.listener.SimpleMessageListenerContainer;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;

/**
 * Reads the events back from RabbitMQ for whatever handles them (the {@link TskAuthEventDispatcher} exists, for
 * example because auth-notifications is on the classpath). On with tsk.auth.rabbitmq.enabled=true; switch the reading
 * side off with tsk.auth.rabbitmq.consumer.enabled=false.
 *
 * Declares a durable queue (tsk.auth.rabbitmq.queue, default tsk-auth-notifications) bound to the exchange with
 * {@code #} (every event), and its dead-letter queue {@code <queue>.dlq} for events that failed.
 */
@AutoConfiguration(after = RabbitEventsAutoConfiguration.class, afterName = {
        "dev.tsk.auth.events.TskEventsAutoConfiguration",
        "org.springframework.boot.autoconfigure.amqp.RabbitAutoConfiguration",
        "org.springframework.boot.amqp.autoconfigure.RabbitAutoConfiguration"})
@ConditionalOnClass(SimpleMessageListenerContainer.class)
@ConditionalOnExpression("${tsk.auth.rabbitmq.enabled:false} and ${tsk.auth.rabbitmq.consumer.enabled:true}")
public class RabbitEventsConsumerAutoConfiguration {

    static final String DLQ_SUFFIX = ".dlq";

    @Value("${tsk.auth.rabbitmq.queue:tsk-auth-notifications}")
    private String queue;

    @Bean
    @ConditionalOnBean({TskAuthEventDispatcher.class, TopicExchange.class})
    @ConditionalOnMissingBean(name = "tskAuthEventsQueue")
    public Declarables tskAuthEventsQueue(TopicExchange tskAuthEventsExchange) {
        Queue deadLetters = QueueBuilder.durable(queue + DLQ_SUFFIX).build();
        Queue events = QueueBuilder.durable(queue)
                .deadLetterExchange("")                     // the default exchange routes by queue name
                .deadLetterRoutingKey(deadLetters.getName())
                .build();
        Binding binding = BindingBuilder.bind(events).to(tskAuthEventsExchange).with("#");
        return new Declarables(deadLetters, events, binding);
    }

    @Bean
    @ConditionalOnBean(TskAuthEventDispatcher.class)
    @ConditionalOnMissingBean(TskRabbitEventListener.class)
    public TskRabbitEventListener tskRabbitEventListener(TskAuthEventDispatcher dispatcher) {
        return new TskRabbitEventListener(dispatcher);
    }

    @Bean
    @ConditionalOnBean({TskRabbitEventListener.class, ConnectionFactory.class})
    @ConditionalOnMissingBean(name = "tskAuthRabbitListenerContainer")
    public SimpleMessageListenerContainer tskAuthRabbitListenerContainer(
            ConnectionFactory connectionFactory, TskRabbitEventListener listener,
            @Value("${tsk.auth.rabbitmq.consumer.auto-startup:true}") boolean autoStartup) {
        SimpleMessageListenerContainer container = new SimpleMessageListenerContainer(connectionFactory);
        container.setQueueNames(queue);
        container.setMessageListener(listener);
        container.setDefaultRequeueRejected(false);
        container.setAutoStartup(autoStartup);
        return container;
    }
}
