package dev.tsk.auth.autoconfigure;

import dev.tsk.auth.autoconfigure.controller.AccountFactorsApi;
import dev.tsk.auth.autoconfigure.controller.TskAccountFactorsController;
import dev.tsk.auth.core.mfa.BackupCodes;
import dev.tsk.auth.core.mfa.FactorService;
import dev.tsk.auth.core.port.CredentialStore;
import dev.tsk.auth.core.port.FactorStore;
import dev.tsk.auth.core.port.TotpSecretEncryptor;
import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.provider.totp.TotpAutoConfiguration;
import dev.tsk.auth.provider.totp.TotpMfaProvider;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

/**
 * The wiring of the second-factor beans in a real context, in the order Spring Boot will really run the
 * auto-configurations: the stores come first, then {@code MfaAutoConfiguration} picks up whatever
 * {@code MfaProvider} beans exist.
 */
class MfaAutoConfigurationTest {

    private ApplicationContextRunner runner() {
        return new ApplicationContextRunner()
                .withBean(UserStore.class, () -> mock(UserStore.class))
                .withBean(CredentialStore.class, () -> mock(CredentialStore.class))
                .withBean(TotpSecretEncryptor.class, () -> mock(TotpSecretEncryptor.class))
                .withConfiguration(AutoConfigurations.of(TotpAutoConfiguration.class, MfaAutoConfiguration.class));
    }

    @Test
    void withAFactorStoreTheServiceBackupCodesAndControllerAreWiredAndTotpIsRegistered() {
        runner().withBean(FactorStore.class, () -> mock(FactorStore.class)).run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx).hasSingleBean(FactorService.class);
            assertThat(ctx).hasSingleBean(BackupCodes.class);
            assertThat(ctx).hasSingleBean(AccountFactorsApi.class);
            assertThat(ctx).hasSingleBean(TotpMfaProvider.class);
            assertThat(ctx.getBean(FactorService.class).supportedTypes()).containsExactly("TOTP");
        });
    }

    @Test
    void totpCanBeSwitchedOffAndTheServiceStillStarts() {
        runner().withBean(FactorStore.class, () -> mock(FactorStore.class))
                .withPropertyValues("tsk.auth.providers.mfa.totp.enabled=false").run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx).doesNotHaveBean(TotpMfaProvider.class);
            assertThat(ctx.getBean(FactorService.class).supportedTypes()).isEmpty();
        });
    }

    @Test
    void anAppsOwnImplementationOfTheApiReplacesTheDefault() {
        AccountFactorsApi custom = mock(AccountFactorsApi.class);
        runner().withBean(FactorStore.class, () -> mock(FactorStore.class))
                .withBean("customFactorsApi", AccountFactorsApi.class, () -> custom).run(ctx -> {
            assertThat(ctx).hasSingleBean(AccountFactorsApi.class);
            assertThat(ctx).doesNotHaveBean(TskAccountFactorsController.class);
        });
    }

    @Test
    void withoutAFactorStoreNothingIsRegisteredAndStartupStillWorks() {
        runner().run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx).doesNotHaveBean(FactorService.class);
            assertThat(ctx).doesNotHaveBean(AccountFactorsApi.class);
        });
    }
}
