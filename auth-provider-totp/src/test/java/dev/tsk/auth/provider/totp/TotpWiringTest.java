package dev.tsk.auth.provider.totp;

import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.Factor;
import dev.tsk.auth.core.port.FactorStore;
import dev.tsk.auth.core.port.TotpSecretEncryptor;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

/** TOTP is on by default where factors and secret encryption exist, and its issuer name is configurable. */
class TotpWiringTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(TotpAutoConfiguration.class))
            .withBean(FactorStore.class, () -> mock(FactorStore.class))
            .withBean(TotpSecretEncryptor.class, () -> mock(TotpSecretEncryptor.class));

    @Test
    void theIssuerNameShowsInTheAuthenticatorApp() {
        runner.withPropertyValues("tsk.auth.providers.mfa.totp.issuer=Acme Corp").run(ctx -> {
            TotpMfaProvider provider = ctx.getBean(TotpMfaProvider.class);
            assertThat(provider.mfaType()).isEqualTo("TOTP");
            assertThat(ctx.getBean(TotpProperties.class).isEnabled()).isTrue();
            TotpSecretEncryptor encryptor = ctx.getBean(TotpSecretEncryptor.class);
            BaseUser user = new BaseUser();
            user.setId("u1");
            Map<String, Object> setup = provider.beginEnrollment(user, new Factor(), Map.of());
            assertThat((String) setup.get("qrUri")).contains("issuer=Acme").contains("u1");
            assertThat(encryptor).isNotNull();
        });
    }

    @Test
    void switchedOffThereIsNoTotp() {
        runner.withPropertyValues("tsk.auth.providers.mfa.totp.enabled=false")
                .run(ctx -> assertThat(ctx).doesNotHaveBean(TotpMfaProvider.class));
    }

    @Test
    void aSecretThatCannotProduceCodesFailsClosed() {
        TotpMfaProvider provider = new TotpMfaProvider(mock(FactorStore.class), new TotpSecretEncryptor() {
            @Override public String encrypt(String plain) { return plain; }
            @Override public String decrypt(String stored) { return stored; }
        }, "Test");
        Factor factor = new Factor();
        factor.setId("FA1");
        factor.data("secret", "!!! not base32 !!!");
        assertThat(provider.verify(new BaseUser(), factor, "123456", null)).isFalse();
        assertThat(provider.confirmEnrollment(new BaseUser(), factor, "123456")).isFalse();
    }
}
