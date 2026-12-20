package dev.tsk.auth.provider.webauthn;

import dev.tsk.auth.core.port.FactorStore;
import dev.tsk.auth.core.provider.PasskeyLoginProvider;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

class WebAuthnAutoConfigurationTest {

    private ApplicationContextRunner runner() {
        return new ApplicationContextRunner()
                .withBean(FactorStore.class, () -> mock(FactorStore.class))
                .withConfiguration(AutoConfigurations.of(WebAuthnAutoConfiguration.class));
    }

    @Test
    void offByDefault() {
        runner().run(ctx -> assertThat(ctx).doesNotHaveBean(WebAuthnMfaProvider.class));
    }

    @Test
    void enabledWithAnIdAndOriginsRegistersTheProvider() {
        runner().withPropertyValues(
                "tsk.auth.providers.mfa.webauthn.enabled=true",
                "tsk.auth.providers.mfa.webauthn.rp-id=example.com",
                "tsk.auth.providers.mfa.webauthn.origins=https://app.example.com,http://localhost:4200").run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx).hasSingleBean(WebAuthnMfaProvider.class);
            assertThat(ctx.getBean(WebAuthnProperties.class).getOrigins())
                    .containsExactlyInAnyOrder("https://app.example.com", "http://localhost:4200");
        });
    }

    @Test
    void enabledWithoutAnIdOrOriginsFailsAtStartupSayingWhatIsMissing() {
        runner().withPropertyValues("tsk.auth.providers.mfa.webauthn.enabled=true").run(ctx ->
                assertThat(ctx).hasFailed().getFailure().hasStackTraceContaining("rp-id is required"));
        runner().withPropertyValues("tsk.auth.providers.mfa.webauthn.enabled=true",
                "tsk.auth.providers.mfa.webauthn.rp-id=example.com").run(ctx ->
                assertThat(ctx).hasFailed().getFailure().hasStackTraceContaining("origins is required"));
    }

    @Test
    void passkeySignInIsOffUnlessAskedFor() {
        String[] on = {"tsk.auth.providers.mfa.webauthn.enabled=true",
                "tsk.auth.providers.mfa.webauthn.rp-id=example.com",
                "tsk.auth.providers.mfa.webauthn.origins=https://app.example.com"};
        runner().withPropertyValues(on).run(ctx -> assertThat(ctx).doesNotHaveBean(PasskeyLoginProvider.class));
        runner().withPropertyValues(on)
                .withPropertyValues("tsk.auth.providers.mfa.webauthn.passkey-login.enabled=true")
                .run(ctx -> assertThat(ctx).hasSingleBean(PasskeyLoginProvider.class));
        runner().withPropertyValues("tsk.auth.providers.mfa.webauthn.passkey-login.enabled=true")
                .run(ctx -> assertThat(ctx).doesNotHaveBean(PasskeyLoginProvider.class));
    }
}
