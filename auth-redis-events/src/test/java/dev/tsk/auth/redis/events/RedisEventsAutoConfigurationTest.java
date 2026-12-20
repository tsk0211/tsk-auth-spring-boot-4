package dev.tsk.auth.redis.events;

import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.events.TskAuthEventDispatcher;
import dev.tsk.auth.events.TskBrokerAuthEventPublisher;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.listener.RedisMessageListenerContainer;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;

class RedisEventsAutoConfigurationTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(RedisEventsAutoConfiguration.class,
                    RedisEventsConsumerAutoConfiguration.class))
            .withBean(StringRedisTemplate.class, () -> mock(StringRedisTemplate.class));

    @Test
    void offUnlessSwitchedOn() {
        runner.run(ctx -> {
            assertThat(ctx).doesNotHaveBean(AuthEventPublisher.class);
            assertThat(ctx).doesNotHaveBean(TskRedisStreamEventListener.class);
        });
    }

    @Test
    void theStreamIsTheDefaultMode() {
        runner.withPropertyValues("tsk.auth.redis.events.enabled=true").run(ctx -> {
            assertThat(ctx).hasNotFailed();
            TskBrokerAuthEventPublisher publisher = (TskBrokerAuthEventPublisher) ctx.getBean(AuthEventPublisher.class);
            assertThat(publisher.sender()).isInstanceOf(TskRedisStreamEventSender.class);
            assertThat(ctx).as("no handler, so nothing is read back").doesNotHaveBean(TskRedisStreamEventListener.class);
        });
    }

    @Test
    void theStreamIsReadBackWhenSomethingHandlesEvents() {
        runner.withPropertyValues("tsk.auth.redis.events.enabled=true")
                .withBean(TskAuthEventDispatcher.class, () -> mock(TskAuthEventDispatcher.class))
                .run(ctx -> assertThat(ctx).hasSingleBean(TskRedisStreamEventListener.class));
    }

    @Test
    void pubSubModeUsesAChannel() {
        RedisMessageListenerContainer container = mock(RedisMessageListenerContainer.class);
        runner.withPropertyValues("tsk.auth.redis.events.enabled=true", "tsk.auth.redis.events.mode=pubsub")
                .withBean(TskAuthEventDispatcher.class, () -> mock(TskAuthEventDispatcher.class))
                .withBean("tskAuthRedisEventListenerContainer", RedisMessageListenerContainer.class, () -> container)
                .run(ctx -> {
                    assertThat(ctx).hasNotFailed();
                    TskBrokerAuthEventPublisher publisher =
                            (TskBrokerAuthEventPublisher) ctx.getBean(AuthEventPublisher.class);
                    assertThat(publisher.sender()).isInstanceOf(TskRedisPubSubEventSender.class);
                    assertThat(ctx).hasSingleBean(TskRedisPubSubEventListener.class);
                    assertThat(ctx).doesNotHaveBean(TskRedisStreamEventListener.class);
                });
    }

    @Test
    void theReadingSideCanBeSwitchedOff() {
        runner.withPropertyValues("tsk.auth.redis.events.enabled=true", "tsk.auth.redis.events.consumer.enabled=false")
                .withBean(TskAuthEventDispatcher.class, () -> mock(TskAuthEventDispatcher.class))
                .run(ctx -> {
                    assertThat(ctx).hasSingleBean(AuthEventPublisher.class);
                    assertThat(ctx).doesNotHaveBean(TskRedisStreamEventListener.class);
                });
    }

    @Test
    void anUnknownModeFailsAtStartup() {
        runner.withPropertyValues("tsk.auth.redis.events.enabled=true", "tsk.auth.redis.events.mode=queue")
                .run(ctx -> assertThat(ctx).hasFailed());
        assertThatThrownBy(() -> RedisEventsAutoConfiguration.modeOf("queue")).hasMessageContaining("'queue'");
        assertThat(RedisEventsAutoConfiguration.modeOf(" PubSub ")).isEqualTo("pubsub");
        assertThat(RedisEventsAutoConfiguration.modeOf(null)).isEqualTo("stream");
    }
}
