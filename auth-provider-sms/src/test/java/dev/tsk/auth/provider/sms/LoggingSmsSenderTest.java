package dev.tsk.auth.provider.sms;

import dev.tsk.auth.core.port.SmsSender;
import dev.tsk.auth.core.port.FactorStore;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

/**
 * The stub that is used until an application registers a real sender must not put login codes into a log file
 * outside development.
 */
@ExtendWith(OutputCaptureExtension.class)
class LoggingSmsSenderTest {

    private static final String SECRET = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";

    @Test
    void theMessageWithTheCodeIsWithheldByDefault(CapturedOutput output) {
        new LoggingSmsSender().send("+14155550123", "Acme code: 482913");

        assertThat(output.getAll()).doesNotContain("482913").contains("NOT delivered").contains("+14*******23");
    }

    @Test
    void theMessageIsShownWhenRevealingIsSwitchedOn(CapturedOutput output) {
        new LoggingSmsSender(true).send("+14155550123", "Acme code: 482913");

        assertThat(output.getAll()).contains("482913");
    }

    private static ApplicationContextRunner runner() {
        return new ApplicationContextRunner()
                .withBean(FactorStore.class, () -> mock(FactorStore.class))
                .withConfiguration(AutoConfigurations.of(SmsAutoConfiguration.class))
                .withPropertyValues("tsk.auth.providers.mfa.sms.enabled=true", "tsk.auth.jwt.master-secret=" + SECRET);
    }

    @Test
    void theAutoConfiguredStubWithholdsInProductionAndRevealsForDevLocalOrTheSwitch(CapturedOutput output) {
        runner().run(ctx -> ctx.getBean(SmsSender.class).send("+14155550123", "code 111111"));
        assertThat(output.getAll()).doesNotContain("111111");

        runner().withPropertyValues("spring.profiles.active=prod").run(ctx -> ctx.getBean(SmsSender.class).send("+14155550123", "code 222222"));
        assertThat(output.getAll()).doesNotContain("222222");

        runner().withPropertyValues("spring.profiles.active=dev").run(ctx -> ctx.getBean(SmsSender.class).send("+14155550123", "code 333333"));
        assertThat(output.getAll()).contains("333333");

        runner().withPropertyValues("tsk.auth.providers.mfa.sms.log-codes=true").run(ctx -> ctx.getBean(SmsSender.class).send("+14155550123", "code 444444"));
        assertThat(output.getAll()).contains("444444");
    }
}
