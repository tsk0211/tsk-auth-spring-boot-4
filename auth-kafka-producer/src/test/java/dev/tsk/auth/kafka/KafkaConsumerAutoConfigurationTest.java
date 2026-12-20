package dev.tsk.auth.kafka;

import dev.tsk.auth.events.TskAuthEventDispatcher;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

class KafkaConsumerAutoConfigurationTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(KafkaConsumerAutoConfiguration.class));

    @Test
    void theTopicIsConsumedWhenSomethingHandlesEvents() {
        runner.withBean(TskAuthEventDispatcher.class, () -> mock(TskAuthEventDispatcher.class))
                .run(ctx -> assertThat(ctx).hasSingleBean(TskKafkaAuthEventListener.class));
    }

    @Test
    void nothingIsConsumedWhenNothingHandlesEvents() {
        runner.run(ctx -> assertThat(ctx).doesNotHaveBean(TskKafkaAuthEventListener.class));
    }

    @Test
    void theConsumerCanBeSwitchedOff() {
        runner.withBean(TskAuthEventDispatcher.class, () -> mock(TskAuthEventDispatcher.class))
                .withPropertyValues("tsk.auth.kafka.consumer.enabled=false")
                .run(ctx -> assertThat(ctx).doesNotHaveBean(TskKafkaAuthEventListener.class));
    }
}
