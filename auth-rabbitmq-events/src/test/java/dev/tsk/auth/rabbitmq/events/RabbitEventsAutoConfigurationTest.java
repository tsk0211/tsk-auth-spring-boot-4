package dev.tsk.auth.rabbitmq.events;

import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.events.TskAuthEventDispatcher;
import dev.tsk.auth.events.TskBrokerAuthEventPublisher;
import org.junit.jupiter.api.Test;
import org.springframework.amqp.core.Binding;
import org.springframework.amqp.core.Declarables;
import org.springframework.amqp.core.Queue;
import org.springframework.amqp.core.TopicExchange;
import org.springframework.amqp.rabbit.connection.ConnectionFactory;
import org.springframework.amqp.rabbit.core.RabbitTemplate;
import org.springframework.amqp.rabbit.listener.SimpleMessageListenerContainer;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

class RabbitEventsAutoConfigurationTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(RabbitEventsAutoConfiguration.class,
                    RabbitEventsConsumerAutoConfiguration.class))
            .withBean(RabbitTemplate.class, () -> mock(RabbitTemplate.class))
            .withBean(ConnectionFactory.class, () -> mock(ConnectionFactory.class))
            .withPropertyValues("tsk.auth.rabbitmq.consumer.auto-startup=false");

    @Test
    void offUnlessSwitchedOn() {
        runner.run(ctx -> {
            assertThat(ctx).doesNotHaveBean(AuthEventPublisher.class);
            assertThat(ctx).doesNotHaveBean(TopicExchange.class);
        });
    }

    @Test
    void publishesToADurableTopicExchange() {
        runner.withPropertyValues("tsk.auth.rabbitmq.enabled=true", "tsk.auth.rabbitmq.exchange=my.events").run(ctx -> {
            assertThat(ctx).hasNotFailed();
            TopicExchange exchange = ctx.getBean(TopicExchange.class);
            assertThat(exchange.getName()).isEqualTo("my.events");
            assertThat(exchange.isDurable()).isTrue();
            TskBrokerAuthEventPublisher publisher = (TskBrokerAuthEventPublisher) ctx.getBean(AuthEventPublisher.class);
            assertThat(publisher.sender()).isInstanceOf(TskRabbitEventSender.class);
            assertThat(ctx).as("no handler, so no queue").doesNotHaveBean(SimpleMessageListenerContainer.class);
        });
    }

    @Test
    void readsBackFromAQueueWithADeadLetterQueueWhenSomethingHandlesEvents() {
        runner.withPropertyValues("tsk.auth.rabbitmq.enabled=true")
                .withBean(TskAuthEventDispatcher.class, () -> mock(TskAuthEventDispatcher.class))
                .run(ctx -> {
                    assertThat(ctx).hasNotFailed();
                    Declarables declared = ctx.getBean("tskAuthEventsQueue", Declarables.class);
                    Queue events = declared.getDeclarablesByType(Queue.class).stream()
                            .filter(q -> q.getName().equals("tsk-auth-notifications")).findFirst().orElseThrow();
                    assertThat(events.getArguments())
                            .containsEntry("x-dead-letter-exchange", "")
                            .containsEntry("x-dead-letter-routing-key", "tsk-auth-notifications.dlq");
                    assertThat(declared.getDeclarablesByType(Binding.class)).singleElement()
                            .satisfies(b -> assertThat(b.getRoutingKey()).isEqualTo("#"));
                    SimpleMessageListenerContainer container = ctx.getBean(SimpleMessageListenerContainer.class);
                    assertThat(container.getQueueNames()).containsExactly("tsk-auth-notifications");
                    assertThat(container.isAutoStartup()).isFalse();
                });
    }

    @Test
    void theReadingSideCanBeSwitchedOff() {
        runner.withPropertyValues("tsk.auth.rabbitmq.enabled=true", "tsk.auth.rabbitmq.consumer.enabled=false")
                .withBean(TskAuthEventDispatcher.class, () -> mock(TskAuthEventDispatcher.class))
                .run(ctx -> {
                    assertThat(ctx).hasSingleBean(AuthEventPublisher.class);
                    assertThat(ctx).doesNotHaveBean(TskRabbitEventListener.class);
                });
    }
}
