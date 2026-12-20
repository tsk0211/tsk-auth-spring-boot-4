package dev.tsk.payments.autoconfigure;

import dev.tsk.payments.recurring.RecurringProvider;
import dev.tsk.payments.recurring.RecurringProviders;
import dev.tsk.payments.recurring.RecurringWebhookHandler;
import dev.tsk.payments.recurring.TskRecurringListener;
import dev.tsk.payments.support.FakeProvider;
import dev.tsk.payments.support.PaymentsFixture;
import dev.tsk.payments.web.TskRecurringWebhookController;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

class TskRecurringConfigurationTest {

    @Test
    void theGatewaysTheHandlerAndTheEndpointAreWired() {
        RecurringProvider stripe = Mockito.mock(RecurringProvider.class);
        Mockito.when(stripe.id()).thenReturn("stripe");
        new WebApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(TskPaymentsAutoConfiguration.class))
                .withPropertyValues("tsk.payments.enabled=true", "tsk.payments.store=memory", "tsk.payments.default-provider=fake")
                .withBean("fakeProvider", FakeProvider.class, () -> new FakeProvider("fake"))
                .withBean("credits", dev.tsk.payments.api.TskPayableResolver.class, () -> PaymentsFixture.CREDITS)
                .withBean(RecurringProvider.class, () -> stripe)
                .withBean(TskRecurringListener.class, () -> (p, e) -> { })
                .run(ctx -> {
                    assertThat(ctx).hasNotFailed();
                    assertThat(ctx.getBean(RecurringProviders.class).get("stripe")).contains(stripe);
                    assertThat(ctx).hasSingleBean(RecurringWebhookHandler.class).hasSingleBean(TskRecurringWebhookController.class);
                });
    }
}
