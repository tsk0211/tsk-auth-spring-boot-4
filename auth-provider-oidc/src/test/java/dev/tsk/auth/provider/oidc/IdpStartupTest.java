package dev.tsk.auth.provider.oidc;

import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;

import static org.assertj.core.api.Assertions.assertThat;

/** The real startup path: a Spring context built from {@code idp.*} settings, not the auto-configuration called by hand. */
class IdpStartupTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(OidcAutoConfiguration.class));

    @Test
    void googleFromTwoSettingsAloneBecomesALoginProvider() {
        runner.withPropertyValues("idp.google.client-id=gid", "idp.google.client-secret=gsecret").run(context -> {
            assertThat(context).hasNotFailed();
            ClientRegistrationRepository repository = context.getBean(ClientRegistrationRepository.class);
            ClientRegistration google = repository.findByRegistrationId("google");
            assertThat(google).isNotNull();
            assertThat(google.getClientId()).isEqualTo("gid");
            assertThat(google.getClientName()).isEqualTo("Google");
        });
    }

    @Test
    void theDisplayNameAndAGatewayUrlReachTheRegistration() {
        runner.withPropertyValues("idp.google.enabled=true", "idp.google.client-id=gid", "idp.google.client-secret=gsecret",
                "idp.google.display-name=Sign in with Google", "tsk.auth.api-gateway-url=https://api.example.com").run(context -> {
            ClientRegistration google = context.getBean(ClientRegistrationRepository.class).findByRegistrationId("google");
            assertThat(google.getClientName()).isEqualTo("Sign in with Google");
            assertThat(google.getRedirectUri()).isEqualTo("https://api.example.com/login/oauth2/code/{registrationId}");
        });
    }

    @Test
    void switchedOffMeansNotRegisteredEvenWithCredentials() {
        runner.withPropertyValues("idp.google.enabled=false", "idp.google.client-id=gid", "idp.google.client-secret=gsecret").run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(context.getBean(ClientRegistrationRepository.class).findByRegistrationId("google")).isNull();
        });
    }

    @Test
    void switchedOnWithoutASecretFailsStartupNamingTheSetting() {
        runner.withPropertyValues("idp.google.enabled=true", "idp.google.client-id=gid").run(context -> {
            assertThat(context).hasFailed();
            assertThat(context.getStartupFailure()).hasStackTraceContaining("idp.google.client-secret");
        });
    }

    @Test
    void nothingConfiguredStillStartsWithAnEmptyRepository() {
        runner.run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(context.getBean(ClientRegistrationRepository.class).findByRegistrationId("google")).isNull();
        });
    }
}
