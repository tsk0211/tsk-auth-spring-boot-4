package dev.tsk.payments.autoconfigure;

import dev.tsk.payments.port.PaymentAccess;
import dev.tsk.payments.support.FakeProvider;
import dev.tsk.payments.support.PaymentsFixture;
import dev.tsk.payments.web.TskPaymentAccess;
import dev.tsk.payments.web.TskPaymentAdminController;
import dev.tsk.payments.web.TskPaymentController;
import dev.tsk.payments.web.TskPaymentWebhookController;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

/** In a web app the buyer and webhook endpoints come up, and the admin ones only when switched on. */
class TskPaymentsWebConfigurationTest {

    private final WebApplicationContextRunner runner = new WebApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(TskPaymentsAutoConfiguration.class))
            .withPropertyValues("tsk.payments.enabled=true", "tsk.payments.store=memory", "tsk.payments.default-provider=fake")
            .withBean("fakeProvider", FakeProvider.class, () -> new FakeProvider("fake"))
            .withBean("credits", dev.tsk.payments.api.TskPayableResolver.class, () -> PaymentsFixture.CREDITS);

    @Test
    void buyerAndWebhookEndpointsComeUpAndAdminStaysOff() {
        runner.run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx).hasSingleBean(TskPaymentController.class).hasSingleBean(TskPaymentWebhookController.class)
                    .doesNotHaveBean(TskPaymentAdminController.class);
            assertThat(ctx.getBean(PaymentAccess.class)).isInstanceOf(TskPaymentAccess.class);
        });
    }

    @Test
    void theAdminEndpointsComeUpWhenSwitchedOn() {
        runner.withPropertyValues("tsk.payments.admin.enabled=true", "tsk.payments.admin.authorities=ROLE_ADMIN")
                .run(ctx -> assertThat(ctx).hasSingleBean(TskPaymentAdminController.class));
    }
}
