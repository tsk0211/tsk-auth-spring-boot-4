package dev.tsk.auth.provider.oauth2;

import dev.tsk.auth.core.model.ExternalProvider;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/** Which providers are live: registered with Spring, and not explicitly switched off. Decided at startup. */
class RegistrationProviderCatalogTest {

    private static ClientRegistration registration(String id, String name, String... scopes) {
        ClientRegistration.Builder b = ClientRegistration.withRegistrationId(id)
                .clientId("cid-" + id).clientSecret("secret")
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("{baseUrl}/login/oauth2/code/{registrationId}")
                .scope(scopes)
                .authorizationUri("https://" + id + ".example/auth")
                .tokenUri("https://" + id + ".example/token")
                .userNameAttributeName("sub");
        if (name != null) b.clientName(name);
        return b.build();
    }

    @SuppressWarnings("unchecked")
    private static ObjectProvider<ClientRegistrationRepository> repo(ClientRegistration... registrations) {
        ObjectProvider<ClientRegistrationRepository> p = mock(ObjectProvider.class);
        when(p.getIfAvailable()).thenReturn(registrations.length == 0 ? null : new InMemoryClientRegistrationRepository(registrations));
        return p;
    }

    private static final ClientRegistration GOOGLE = registration("google", "Google", "openid", "email");
    private static final ClientRegistration GITHUB = registration("github", "GitHub", "read:user", "user:email");

    @Test
    void everyRegisteredProviderIsLiveByDefaultInAStableOrder() {
        var catalog = new RegistrationProviderCatalog(repo(GOOGLE, GITHUB), new MockEnvironment());

        assertThat(catalog.live()).extracting(ExternalProvider::id).containsExactly("github", "google");   // GitHub < Google
        assertThat(new RegistrationProviderCatalog(repo(GITHUB, GOOGLE), new MockEnvironment()).live())
                .as("the order does not depend on how they were registered").extracting(ExternalProvider::id).containsExactly("github", "google");
        assertThat(catalog.isLive("google")).isTrue();
        assertThat(catalog.isLive("github")).isTrue();
    }

    @Test
    void openidProvidersAreOidcAndTheRestAreOauth2() {
        var catalog = new RegistrationProviderCatalog(repo(GOOGLE, GITHUB), new MockEnvironment());

        assertThat(catalog.live()).extracting(ExternalProvider::type).containsExactly("oauth2", "oidc");
        assertThat(catalog.live()).extracting(ExternalProvider::name).containsExactly("GitHub", "Google");
    }

    @Test
    void anExplicitFalseTakesARegisteredProviderOutOfUse() {
        var env = new MockEnvironment().withProperty("idp.google.enabled", "false");
        var catalog = new RegistrationProviderCatalog(repo(GOOGLE, GITHUB), env);

        assertThat(catalog.live()).extracting(ExternalProvider::id).containsExactly("github");
        assertThat(catalog.isLive("google")).isFalse();
        assertThat(catalog.isLive("github")).isTrue();
    }

    @Test
    void trueAndUnsetBothMeanLiveWhenRegistered() {
        var env = new MockEnvironment().withProperty("idp.google.enabled", "true");
        var catalog = new RegistrationProviderCatalog(repo(GOOGLE, GITHUB), env);

        assertThat(catalog.live()).extracting(ExternalProvider::id).containsExactly("github", "google");
    }

    @Test
    void enablingAProviderThatIsNotRegisteredMakesNothingAppear() {
        var env = new MockEnvironment().withProperty("idp.facebook.enabled", "true");
        var catalog = new RegistrationProviderCatalog(repo(GOOGLE), env);

        assertThat(catalog.isLive("facebook")).isFalse();
        assertThat(catalog.live()).extracting(ExternalProvider::id).containsExactly("google");
    }

    @Test
    void unknownIdsAreNeverLive() {
        var catalog = new RegistrationProviderCatalog(repo(GOOGLE), new MockEnvironment());
        assertThat(catalog.isLive("nope")).isFalse();
        assertThat(catalog.isLive("")).isFalse();
        assertThat(catalog.isLive(null)).isFalse();
    }

    @Test
    void aMissingNameFallsBackToTheCapitalisedId() {
        var catalog = new RegistrationProviderCatalog(repo(registration("acme-sso", null, "openid")), new MockEnvironment());
        assertThat(catalog.live().get(0).name()).isEqualTo("Acme-sso");

        var sameAsId = new RegistrationProviderCatalog(repo(registration("okta", "okta", "openid")), new MockEnvironment());
        assertThat(sameAsId.live().get(0).name()).isEqualTo("Okta");
    }

    @Test
    void withNoRegistrationsNothingIsLive() {
        var catalog = new RegistrationProviderCatalog(repo(), new MockEnvironment());
        assertThat(catalog.live()).isEmpty();
        assertThat(catalog.isLive("google")).isFalse();
    }
}
