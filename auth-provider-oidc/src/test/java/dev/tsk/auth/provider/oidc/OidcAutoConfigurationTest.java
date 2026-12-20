package dev.tsk.auth.provider.oidc;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.BeanFactory;
import org.springframework.beans.factory.NoSuchBeanDefinitionException;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Iterator;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * The wiring of the login-provider repository: where the {@code idp.*} providers meet the statically configured
 * Spring ones, and what happens when nothing, or nothing reachable, is configured.
 */
class OidcAutoConfigurationTest {

    private OidcAutoConfiguration config;
    private BeanFactory beanFactory;

    @BeforeEach
    void setUp() {
        config = new OidcAutoConfiguration();
        ReflectionTestUtils.setField(config, "apiGatewayUrl", "https://api.example.com");
        beanFactory = mock(BeanFactory.class);
        when(beanFactory.getBean("clientRegistrationRepository", ClientRegistrationRepository.class))
                .thenThrow(new NoSuchBeanDefinitionException("clientRegistrationRepository"));
    }

    private static ClientRegistration registration(String id) {
        return ClientRegistration.withRegistrationId(id)
                .clientId("client-" + id).clientSecret("secret")
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("{baseUrl}/login/oauth2/code/{registrationId}")
                .authorizationUri("https://" + id + ".example/auth")
                .tokenUri("https://" + id + ".example/token")
                .build();
    }

    /** An enabled provider whose discovery document cannot be reached. */
    private static IdpRegistrar unreachableProvider() {
        IdpProvider p = new IdpProvider();
        p.setEnabled(true);
        p.setClientId("c");
        p.setClientSecret("s");
        p.setDiscoveryUrl("http://localhost:1/never");
        return new IdpRegistrar(Map.of("sso", p), "https://api.example.com");
    }

    @Test
    @DisplayName("the registrar bean reads idp.* from the environment")
    void registrarReadsTheEnvironment() {
        MockEnvironment env = new MockEnvironment()
                .withProperty("idp.google.client-id", "id").withProperty("idp.google.client-secret", "secret");

        assertThat(config.idpRegistrar(env).anyEnabled()).isTrue();
        assertThat(config.idpRegistrar(new MockEnvironment()).anyEnabled()).isFalse();
    }

    @Test
    @DisplayName("nothing configured: an empty repository (password-only login is a supported configuration)")
    void emptyWhenNothingConfigured() {
        IdpRegistrar registrar = config.idpRegistrar(new MockEnvironment());

        ClientRegistrationRepository repo = config.oidcClientRegistrationRepository(registrar, beanFactory);

        assertThat(repo).isInstanceOf(OidcAutoConfiguration.EmptyClientRegistrationRepository.class);
        assertThat(repo.findByRegistrationId("any")).isNull();
    }

    @Test
    @DisplayName("the empty repository can be iterated, as empty")
    @SuppressWarnings("unchecked")
    void emptyRepositoryIsIterable() {
        ClientRegistrationRepository repo = new OidcAutoConfiguration.EmptyClientRegistrationRepository();

        assertThat(repo).isInstanceOf(Iterable.class);
        Iterator<ClientRegistration> iterator = ((Iterable<ClientRegistration>) repo).iterator();
        assertThat(iterator.hasNext()).isFalse();
    }

    @Test
    @DisplayName("idp providers are registered from the environment, built in ones without any network")
    void idpProvidersAreRegistered() {
        MockEnvironment env = new MockEnvironment()
                .withProperty("idp.google.client-id", "gid").withProperty("idp.google.client-secret", "gsecret")
                .withProperty("idp.github.client-id", "hid").withProperty("idp.github.client-secret", "hsecret");

        ClientRegistrationRepository repo = config.oidcClientRegistrationRepository(config.idpRegistrar(env), beanFactory);

        assertThat(repo.findByRegistrationId("google").getClientId()).isEqualTo("gid");
        assertThat(repo.findByRegistrationId("github").getClientId()).isEqualTo("hid");
        assertThat(repo.findByRegistrationId("google").getRedirectUri())
                .isEqualTo("https://api.example.com/login/oauth2/code/{registrationId}");
    }

    @Test
    @DisplayName("strict mode: fails startup when providers are switched on but none loads")
    void strictModeThrowsWhenAllProvidersFail() {
        ReflectionTestUtils.setField(config, "strictStartup", true);

        assertThatThrownBy(() -> config.oidcClientRegistrationRepository(unreachableProvider(), beanFactory))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("idp.* providers are switched on but none loaded");
    }

    @Test
    @DisplayName("not strict: the same failure is a warning and an empty repository, not an outage")
    void lenientModeSurvivesUnreachableProviders() {
        ClientRegistrationRepository repo = config.oidcClientRegistrationRepository(unreachableProvider(), beanFactory);

        assertThat(repo).isInstanceOf(OidcAutoConfiguration.EmptyClientRegistrationRepository.class);
    }

    @Test
    @DisplayName("strict mode never fires just because nothing is configured")
    void strictModeIgnoresAnEmptyConfiguration() {
        ReflectionTestUtils.setField(config, "strictStartup", true);

        assertThat(config.oidcClientRegistrationRepository(config.idpRegistrar(new MockEnvironment()), beanFactory))
                .isInstanceOf(OidcAutoConfiguration.EmptyClientRegistrationRepository.class);
    }

    @Test
    @DisplayName("merges the statically configured registrations with the idp ones")
    void mergesStaticAndDynamic() {
        IdpRegistrar registrar = mock(IdpRegistrar.class);
        when(registrar.anyEnabled()).thenReturn(true);
        when(registrar.buildRegistrations()).thenReturn(List.of(registration("dynamic-provider")));
        ClientRegistrationRepository staticRepo = new SimpleRepository(List.of(registration("static-provider")));
        doReturn(staticRepo).when(beanFactory).getBean("clientRegistrationRepository", ClientRegistrationRepository.class);

        ClientRegistrationRepository result = config.oidcClientRegistrationRepository(registrar, beanFactory);

        assertThat(result.findByRegistrationId("dynamic-provider")).isNotNull();
        assertThat(result.findByRegistrationId("static-provider")).isNotNull();
    }

    @Test
    @DisplayName("a missing static repository is fine")
    void staticBeanNotFound() {
        assertThat(config.oidcClientRegistrationRepository(config.idpRegistrar(new MockEnvironment()), beanFactory)).isNotNull();
    }

    @Test
    @DisplayName("EmptyClientRegistrationRepository: findByRegistrationId always returns null")
    void emptyRepositoryFindsNothing() {
        assertThat(new OidcAutoConfiguration.EmptyClientRegistrationRepository().findByRegistrationId("x")).isNull();
    }

    /** A plain repository that is also iterable, like Spring's in-memory one. */
    static class SimpleRepository implements ClientRegistrationRepository, Iterable<ClientRegistration> {
        private final List<ClientRegistration> registrations;
        SimpleRepository(List<ClientRegistration> registrations) { this.registrations = registrations; }
        @Override public ClientRegistration findByRegistrationId(String id) {
            return registrations.stream().filter(r -> r.getRegistrationId().equals(id)).findFirst().orElse(null);
        }
        @Override public Iterator<ClientRegistration> iterator() { return registrations.iterator(); }
    }
}
