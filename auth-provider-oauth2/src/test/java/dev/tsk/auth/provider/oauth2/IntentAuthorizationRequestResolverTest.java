package dev.tsk.auth.provider.oauth2;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.core.port.CookieEncryptor;
import jakarta.servlet.FilterChain;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestRedirectFilter;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.web.util.UriComponentsBuilder;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * The start of a provider sign-in, run through Spring's own redirect filter with our resolver and cookie store: the
 * browser is sent to the provider, carries no HTTP session, and the callback can later recover the intent.
 */
class IntentAuthorizationRequestResolverTest {

    private static final ClientRegistration GOOGLE = ClientRegistration.withRegistrationId("google")
            .clientId("client-1").clientSecret("secret")
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .redirectUri("{baseUrl}/login/oauth2/code/{registrationId}")
            .scope("openid", "email")
            .authorizationUri("https://accounts.example/auth")
            .tokenUri("https://accounts.example/token")
            .userNameAttributeName("sub")
            .build();

    private static IntentAuthorizationRequestResolver resolver(String prompt) {
        @SuppressWarnings("unchecked")
        ObjectProvider<ClientRegistrationRepository> registrations = mock(ObjectProvider.class);
        when(registrations.getObject()).thenReturn(new InMemoryClientRegistrationRepository(GOOGLE));
        return new IntentAuthorizationRequestResolver(registrations, prompt, "/oauth2/authorization");
    }

    private static MockHttpServletRequest start(String path, String intent) {
        MockHttpServletRequest req = new MockHttpServletRequest("GET", path);
        req.setServletPath(path);
        if (intent != null) req.setParameter("intent", intent);
        return req;
    }

    @Test
    void theIntentTheButtonSentIsKeptInTheAuthorizationRequest() {
        OAuth2AuthorizationRequest r = resolver("select_account").resolve(start("/oauth2/authorization/google", "signup"));

        assertThat(r).isNotNull();
        assertThat(r.<String>getAttribute(OAuthIntent.ATTRIBUTE)).isEqualTo("SIGNUP");
        assertThat(r.<String>getAttribute("registration_id")).isEqualTo("google");
    }

    @Test
    void noIntentMeansLoginSoAStrayLinkCannotCreateAnAccount() {
        OAuth2AuthorizationRequest r = resolver("select_account").resolve(start("/oauth2/authorization/google", null));
        assertThat(r.<String>getAttribute(OAuthIntent.ATTRIBUTE)).isEqualTo("LOGIN");
    }

    @Test
    void thePromptIsStillSentToTheProviderAndTheIntentIsNotLeakedToIt() {
        OAuth2AuthorizationRequest r = resolver("select_account").resolve(start("/oauth2/authorization/google", "signup"));

        assertThat(r.getAdditionalParameters()).containsEntry("prompt", "select_account");
        assertThat(r.getAuthorizationRequestUri()).doesNotContain("intent");
    }

    @Test
    void aBlankPromptSendsNone() {
        OAuth2AuthorizationRequest r = resolver("").resolve(start("/oauth2/authorization/google", null));
        assertThat(r.getAdditionalParameters()).doesNotContainKey("prompt");
    }

    @Test
    void aPathThatIsNotAnAuthorizationStartResolvesToNothing() {
        assertThat(resolver("select_account").resolve(start("/v1/auth/sessions", "signup"))).isNull();
    }

    @Test
    void springsRedirectFilterSendsTheBrowserToTheProviderWithAnEncryptedCookieAndNoHttpSession() throws Exception {
        CookieEncryptor encryptor = new CookieAuthorizationRequestRepositoryTest.FakeEncryptor();
        var repo = new CookieAuthorizationRequestRepository(encryptor, true, new ObjectMapper());
        var filter = new OAuth2AuthorizationRequestRedirectFilter(resolver("select_account"));
        filter.setAuthorizationRequestRepository(repo);

        MockHttpServletRequest req = start("/oauth2/authorization/google", "signup");
        MockHttpServletResponse res = new MockHttpServletResponse();
        filter.doFilter(req, res, mock(FilterChain.class));

        // the browser is redirected to the provider, with a state it will bring back
        assertThat(res.getRedirectedUrl()).startsWith("https://accounts.example/auth?");
        String state = UriComponentsBuilder.fromUriString(res.getRedirectedUrl()).build().getQueryParams().getFirst("state");
        assertThat(state).isNotBlank();
        // ...and the request is in a cookie, not a session
        assertThat(req.getSession(false)).isNull();
        String setCookie = res.getHeader("Set-Cookie");
        assertThat(setCookie).startsWith(CookieAuthorizationRequestRepository.cookieName(java.net.URLDecoder.decode(state, StandardCharsets.UTF_8)));

        // the provider sends the browser back with the same state and the cookie: the callback recovers the intent
        MockHttpServletRequest callback = new MockHttpServletRequest("GET", "/login/oauth2/code/google");
        String pair = setCookie.substring(0, setCookie.indexOf(';'));
        callback.setCookies(new Cookie(pair.substring(0, pair.indexOf('=')), pair.substring(pair.indexOf('=') + 1)));
        callback.setParameter("state", java.net.URLDecoder.decode(state, StandardCharsets.UTF_8));
        OAuth2AuthorizationRequest back = repo.removeAuthorizationRequest(callback, new MockHttpServletResponse());

        assertThat(back).isNotNull();
        assertThat(back.<String>getAttribute("nonce")).as("the OIDC nonce survives the round trip").isNotBlank();
        assertThat(callback.getAttribute(OAuthIntent.REQUEST_ATTRIBUTE)).isEqualTo(OAuthIntent.SIGNUP);
        // sanity: the encoded form a real encryptor sees
        assertThat(Base64.getUrlDecoder().decode(pair.substring(pair.indexOf("k1.") + 3))).isNotEmpty();
    }
}
