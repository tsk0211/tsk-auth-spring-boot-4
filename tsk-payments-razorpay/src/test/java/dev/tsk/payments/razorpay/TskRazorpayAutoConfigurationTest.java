package dev.tsk.payments.razorpay;

import dev.tsk.payments.spi.http.GatewayClient;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

/** Razorpay comes up only when payments and Razorpay are both on, and only with its keys and webhook secret. */
class TskRazorpayAutoConfigurationTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(TskRazorpayAutoConfiguration.class))
            .withBean(GatewayClient.class, () -> request -> null);

    private static final String[] ON = {"tsk.payments.enabled=true", "tsk.payments.razorpay.enabled=true"};

    @Test
    void offUnlessBothSwitchesAreOn() {
        runner.run(ctx -> assertThat(ctx).doesNotHaveBean(TskRazorpayProvider.class));
        runner.withPropertyValues("tsk.payments.razorpay.enabled=true").run(ctx -> assertThat(ctx).doesNotHaveBean(TskRazorpayProvider.class));
    }

    @Test
    void comesUpWithItsKeysAndBindsItsSettings() {
        runner.withPropertyValues(ON).withPropertyValues("tsk.payments.razorpay.key-id=rzp_test_1",
                "tsk.payments.razorpay.key-secret=s", "tsk.payments.razorpay.webhook-secret=w",
                "tsk.payments.razorpay.api-base-url=https://rzp.test").run(ctx -> {
            assertThat(ctx).hasSingleBean(TskRazorpayProvider.class);
            TskRazorpayProperties p = ctx.getBean(TskRazorpayProperties.class);
            assertThat(p.isEnabled()).isTrue();
            assertThat(p.getKeySecret()).isEqualTo("s");
            assertThat(p.getApiBaseUrl()).isEqualTo("https://rzp.test");
        });
    }

    @Test
    void eachMissingKeyStopsStartupWithItsName() {
        runner.withPropertyValues(ON).withPropertyValues("tsk.payments.razorpay.key-secret=s", "tsk.payments.razorpay.webhook-secret=w")
                .run(ctx -> assertThat(ctx).hasFailed().getFailure().hasRootCauseMessage(
                        "tsk.payments.razorpay.key-id is required when tsk.payments.razorpay.enabled=true"));
        runner.withPropertyValues(ON).withPropertyValues("tsk.payments.razorpay.key-id=k", "tsk.payments.razorpay.webhook-secret=w")
                .run(ctx -> assertThat(ctx).hasFailed().getFailure().hasRootCauseMessage(
                        "tsk.payments.razorpay.key-secret is required when tsk.payments.razorpay.enabled=true"));
        runner.withPropertyValues(ON).withPropertyValues("tsk.payments.razorpay.key-id=k", "tsk.payments.razorpay.key-secret=s")
                .run(ctx -> assertThat(ctx).hasFailed().getFailure().hasRootCauseMessage(
                        "tsk.payments.razorpay.webhook-secret is required when tsk.payments.razorpay.enabled=true"));
    }
}
