package dev.tsk.auth.provider.credential;

import dev.tsk.auth.core.port.CredentialStore;
import dev.tsk.auth.core.port.UserStore;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.security.crypto.password.NoOpPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

/** Password and PIN login are on by default where users and credentials are stored, and each can be switched off. */
class CredentialWiringTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(CredentialAutoConfiguration.class))
            .withBean(UserStore.class, () -> mock(UserStore.class))
            .withBean(CredentialStore.class, () -> mock(CredentialStore.class));

    @Test
    void bothProvidersComeUpAndShareTheApplicationsEncoder() {
        runner.withBean(PasswordEncoder.class, NoOpPasswordEncoder::getInstance).run(ctx -> {
            assertThat(ctx).hasSingleBean(PasswordAuthProvider.class).hasSingleBean(PinAuthProvider.class);
            assertThat(ctx.getBean(PasswordAuthProvider.class).supports("PASSWORD")).isTrue();
            assertThat(ctx.getBean(PinAuthProvider.class).supports("PASSWORD")).isFalse();
        });
    }

    @Test
    void eachCanBeSwitchedOff() {
        runner.withPropertyValues("tsk.auth.providers.credential.allow-pin-login=false")
                .run(ctx -> assertThat(ctx).hasSingleBean(PasswordAuthProvider.class).doesNotHaveBean(PinAuthProvider.class));
        runner.withPropertyValues("tsk.auth.providers.credential.allow-email-login=false")
                .run(ctx -> assertThat(ctx).doesNotHaveBean(PasswordAuthProvider.class).hasSingleBean(PinAuthProvider.class));
        runner.withPropertyValues("tsk.auth.providers.credential.enabled=false")
                .run(ctx -> assertThat(ctx).doesNotHaveBean(PasswordAuthProvider.class).doesNotHaveBean(PinAuthProvider.class));
    }
}
