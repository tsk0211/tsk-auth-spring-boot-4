package dev.tsk.payments.stripe;

import dev.tsk.payments.spi.http.GatewayClient;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

/** Stripe comes up only when payments and Stripe are both on, and only with a key and a webhook secret. */
class TskStripeAutoConfigurationTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(TskStripeAutoConfiguration.class))
            .withBean(GatewayClient.class, () -> request -> null);

    @Test
    void offUnlessBothSwitchesAreOn() {
        runner.run(ctx -> assertThat(ctx).doesNotHaveBean(TskStripeProvider.class));
        runner.withPropertyValues("tsk.payments.enabled=true").run(ctx -> assertThat(ctx).doesNotHaveBean(TskStripeProvider.class));
    }

    @Test
    void comesUpWithItsKeysAndBindsItsSettings() {
        runner.withPropertyValues("tsk.payments.enabled=true", "tsk.payments.stripe.enabled=true",
                "tsk.payments.stripe.api-key=sk_test_1", "tsk.payments.stripe.webhook-secret=whsec_1",
                "tsk.payments.stripe.api-version=2025-01-01", "tsk.payments.stripe.success-url=https://app/ok",
                "tsk.payments.stripe.cancel-url=https://app/no", "tsk.payments.stripe.payment-method-types=card",
                "tsk.payments.stripe.api-base-url=https://stripe.test").run(ctx -> {
            assertThat(ctx).hasSingleBean(TskStripeProvider.class);
            TskStripeProperties p = ctx.getBean(TskStripeProperties.class);
            assertThat(p.getApiVersion()).isEqualTo("2025-01-01");
            assertThat(p.getSuccessUrl()).isEqualTo("https://app/ok");
            assertThat(p.getCancelUrl()).isEqualTo("https://app/no");
            assertThat(p.getPaymentMethodTypes()).containsExactly("card");
            assertThat(p.getApiBaseUrl()).isEqualTo("https://stripe.test");
            assertThat(p.isEnabled()).isTrue();
        });
    }

    @Test
    void aMissingKeyOrSecretStopsStartup() {
        runner.withPropertyValues("tsk.payments.enabled=true", "tsk.payments.stripe.enabled=true",
                "tsk.payments.stripe.webhook-secret=whsec_1").run(ctx ->
                assertThat(ctx).hasFailed().getFailure().hasRootCauseMessage(
                        "tsk.payments.stripe.api-key is required when tsk.payments.stripe.enabled=true"));
        runner.withPropertyValues("tsk.payments.enabled=true", "tsk.payments.stripe.enabled=true",
                "tsk.payments.stripe.api-key=sk_test_1", "tsk.payments.stripe.webhook-secret= ").run(ctx ->
                assertThat(ctx).hasFailed().getFailure().hasRootCauseMessage(
                        "tsk.payments.stripe.webhook-secret is required when tsk.payments.stripe.enabled=true"));
    }
}
