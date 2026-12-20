package dev.tsk.auth.provider.sms;

import dev.tsk.auth.core.port.FactorStore;
import dev.tsk.auth.core.port.SmsSender;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

class SmsAutoConfigurationTest {

    // base64 of 32 bytes
    private static final String SECRET = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";

    private ApplicationContextRunner runner() {
        return new ApplicationContextRunner()
                .withBean(FactorStore.class, () -> mock(FactorStore.class))
                .withConfiguration(AutoConfigurations.of(SmsAutoConfiguration.class));
    }

    @Test
    void offByDefault() {
        runner().withPropertyValues("tsk.auth.jwt.master-secret=" + SECRET).run(ctx -> {
            assertThat(ctx).doesNotHaveBean(SmsMfaProvider.class);
            assertThat(ctx).doesNotHaveBean(SmsSender.class);
        });
    }

    @Test
    void enabledGivesTheProviderAndTheLoggingStub() {
        runner().withPropertyValues("tsk.auth.providers.mfa.sms.enabled=true", "tsk.auth.jwt.master-secret=" + SECRET).run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx).hasSingleBean(SmsMfaProvider.class);
            assertThat(ctx.getBean(SmsSender.class)).isInstanceOf(LoggingSmsSender.class);
        });
    }

    @Test
    void anAppsOwnSenderReplacesTheStub() {
        SmsSender mine = (to, msg) -> { };
        runner().withBean("mine", SmsSender.class, () -> mine)
                .withPropertyValues("tsk.auth.providers.mfa.sms.enabled=true", "tsk.auth.jwt.master-secret=" + SECRET).run(ctx -> {
            assertThat(ctx).hasSingleBean(SmsSender.class);
            assertThat(ctx.getBean(SmsSender.class)).isSameAs(mine);
        });
    }

    @Test
    void withoutAMasterSecretNothingIsRegistered() {
        runner().withPropertyValues("tsk.auth.providers.mfa.sms.enabled=true").run(ctx ->
                assertThat(ctx).doesNotHaveBean(SmsMfaProvider.class));
    }
}
