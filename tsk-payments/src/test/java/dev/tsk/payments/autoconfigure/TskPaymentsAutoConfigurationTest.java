package dev.tsk.payments.autoconfigure;

import dev.tsk.payments.service.PaymentProviderRouter;
import dev.tsk.payments.service.PaymentService;
import dev.tsk.payments.service.TskPaymentService;
import dev.tsk.payments.support.FakeProvider;
import dev.tsk.payments.support.PaymentsFixture;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

class TskPaymentsAutoConfigurationTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(TskPaymentsAutoConfiguration.class));

    private ApplicationContextRunner enabledInMemory() {
        return runner.withPropertyValues("tsk.payments.enabled=true", "tsk.payments.store=memory",
                        "tsk.payments.default-provider=fake")
                .withBean("fakeProvider", FakeProvider.class, () -> new FakeProvider("fake"))
                .withBean("credits", dev.tsk.payments.api.TskPayableResolver.class, () -> PaymentsFixture.CREDITS);
    }

    @Test
    void offByDefault() {
        runner.run(ctx -> assertThat(ctx).doesNotHaveBean(PaymentService.class).doesNotHaveBean(PaymentProviderRouter.class));
    }

    @Test
    void enabledWiresTheService() {
        enabledInMemory().run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx).hasSingleBean(PaymentService.class).getBean(PaymentService.class).isInstanceOf(TskPaymentService.class);
            assertThat(ctx).hasSingleBean(PaymentProviderRouter.class);
        });
    }

    @Test
    void anAppBeanReplacesTheDefault() {
        PaymentService mine = Mockito.mock(PaymentService.class);
        enabledInMemory().withBean(PaymentService.class, () -> mine)
                .run(ctx -> assertThat(ctx.getBean(PaymentService.class)).isSameAs(mine));
    }

    @Test
    void neverFallsBackToMemoryByAccident() {
        enabledInMemory().withPropertyValues("tsk.payments.store=auto").run(ctx -> assertThat(ctx).hasFailed());
    }

    @Test
    void failsWithoutAnythingToSell() {
        runner.withPropertyValues("tsk.payments.enabled=true", "tsk.payments.store=memory", "tsk.payments.default-provider=fake")
                .withBean("fakeProvider", FakeProvider.class, () -> new FakeProvider("fake"))
                .run(ctx -> assertThat(ctx).hasFailed()
                        .getFailure().hasStackTraceContaining("no TskPayableResolver"));
    }
}
