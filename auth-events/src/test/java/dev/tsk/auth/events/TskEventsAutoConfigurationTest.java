package dev.tsk.auth.events;

import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

class TskEventsAutoConfigurationTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(TskEventsAutoConfiguration.class));

    @Test
    void theDispatcherExistsOnlyWhenSomethingHandlesEvents() {
        runner.run(ctx -> assertThat(ctx).doesNotHaveBean(TskAuthEventDispatcher.class));

        TskAuthEventHandler handler = event -> { };
        runner.withBean(TskAuthEventHandler.class, () -> handler).run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx.getBean(TskAuthEventDispatcher.class).handlers()).containsExactly(handler);
        });
    }
}
