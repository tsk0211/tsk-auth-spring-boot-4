package dev.tsk.auth.subscription;

import dev.tsk.auth.autoconfigure.AuthAutoConfiguration;
import dev.tsk.auth.core.port.SubscriptionPort;
import dev.tsk.auth.subscription.support.SubscriptionDb;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.jdbc.core.JdbcTemplate;

import static org.assertj.core.api.Assertions.assertThat;

class SubscriptionAutoConfigurationTest {

    private final SubscriptionDb db = new SubscriptionDb();
    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(AuthAutoConfiguration.class, SubscriptionAutoConfiguration.class,
                    SubscriptionStoreAutoConfiguration.class, SubscriptionFeaturesAutoConfiguration.class))
            .withBean(JdbcTemplate.class, () -> db.jdbc);

    @Test
    void whenEnabledTheDatabasePlansWinOverTheCoresFreeTierFallback() {
        runner.withPropertyValues("tsk.auth.subscription.enabled=true")
                .run(ctx -> {
                    assertThat(ctx).hasNotFailed();
                    assertThat(ctx.getBean(SubscriptionPort.class)).isInstanceOf(TskSubscriptionService.class);
                });
    }

    @Test
    void whenOffTheCoreFallbackStays() {
        runner.run(ctx -> assertThat(ctx.getBean(SubscriptionPort.class)).isNotInstanceOf(TskSubscriptionService.class));
    }
}
