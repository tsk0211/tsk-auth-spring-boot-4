package dev.tsk.auth.kafka;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import dev.tsk.auth.autoconfigure.AuthAutoConfiguration;
import dev.tsk.auth.core.port.AuthEventPublisher;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

class KafkaProducerAutoConfigurationTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(AuthAutoConfiguration.class, KafkaProducerAutoConfiguration.class))
            .withBean(ObjectMapper.class, ObjectMapper::new);

    @Test
    void whenEnabledTheKafkaPublisherWinsOverTheCoresNoOpFallback() {
        runner.withPropertyValues("tsk.auth.kafka.enabled=true").run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx.getBean(AuthEventPublisher.class)).isInstanceOf(KafkaAuthEventPublisher.class);
        });
    }

    @Test
    void theApplicationsObjectMapperIsLeftAsItWas() {
        runner.withPropertyValues("tsk.auth.kafka.enabled=true").run(ctx -> {
            ObjectMapper shared = ctx.getBean(ObjectMapper.class);
            assertThat(shared.isEnabled(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS)).isTrue();
            assertThat(shared.getRegisteredModuleIds()).doesNotContain("jackson-datatype-jsr310");
        });
    }

    @Test
    void whenNotEnabledTheCoreFallbackStays() {
        runner.run(ctx -> assertThat(ctx.getBean(AuthEventPublisher.class)).isNotInstanceOf(KafkaAuthEventPublisher.class));
    }
}
