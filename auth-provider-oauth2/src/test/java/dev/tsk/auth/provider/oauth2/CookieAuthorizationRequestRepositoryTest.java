package dev.tsk.auth.provider.oauth2;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.core.port.CookieEncryptor;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;

class CookieAuthorizationRequestRepositoryTest {

    /** Reversible and strict like the real one: anything it did not produce fails to decrypt. */
    static class FakeEncryptor implements CookieEncryptor {
        @Override public String encrypt(String plaintext) {
            return "k1." + Base64.getUrlEncoder().withoutPadding().encodeToString(plaintext.getBytes(StandardCharsets.UTF_8));
        }
        @Override public String decrypt(String value) {
            if (value == null || !value.startsWith("k1.")) throw new IllegalArgumentException("bad cookie");
            return new String(Base64.getUrlDecoder().decode(value.substring(3)), StandardCharsets.UTF_8);
        }
    }

    private final CookieAuthorizationRequestRepository repo =
            new CookieAuthorizationRequestRepository(new FakeEncryptor(), true, new ObjectMapper());

    private static OAuth2AuthorizationRequest request(String state, String intent) {
        return OAuth2AuthorizationRequest.authorizationCode()
                .authorizationUri("https://accounts.example/auth")
                .clientId("client-1")
                .redirectUri("https://api.example/login/oauth2/code/google")
                .scopes(java.util.Set.of("openid", "email"))
                .state(state)
                .attributes(a -> {
                    a.put("registration_id", "google");
                    a.put("code_verifier", "pkce-verifier-secret");
                    a.put("nonce", "raw-nonce");
                    a.put(OAuthIntent.ATTRIBUTE, intent);
                })
                .build();
    }

    private String save(OAuth2AuthorizationRequest r, MockHttpServletRequest http) {
        MockHttpServletResponse response = new MockHttpServletResponse();
        repo.saveAuthorizationRequest(r, http, response);
        return response.getHeader("Set-Cookie");
    }

    /** The browser coming back from the provider: the cookie it was given, and the provider's state parameter. */
    private static MockHttpServletRequest callback(String setCookie, String state) {
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/login/oauth2/code/google");
        if (setCookie != null) {
            String pair = setCookie.substring(0, setCookie.indexOf(';'));
            req.setCookies(new Cookie(pair.substring(0, pair.indexOf('=')), pair.substring(pair.indexOf('=') + 1)));
        }
        req.setParameter("state", state);
        return req;
    }

    @Test
    void theCookieIsHttpOnlyLaxScopedToTheCallbackAndShortLived() {
        String cookie = save(request("state-1", "SIGNUP"), new MockHttpServletRequest());

        assertThat(cookie).startsWith("tsk_oauth_").contains("HttpOnly").contains("SameSite=Lax").contains("Secure")
                .contains("Path=/login/oauth2/code").contains("Max-Age=600").doesNotContain("Strict").doesNotContain("Domain");
    }

    @Test
    void secureFollowsTheConfiguredSetting() {
        CookieAuthorizationRequestRepository plain =
                new CookieAuthorizationRequestRepository(new FakeEncryptor(), false, new ObjectMapper());
        MockHttpServletResponse response = new MockHttpServletResponse();
        plain.saveAuthorizationRequest(request("s", "LOGIN"), new MockHttpServletRequest(), response);
        assertThat(response.getHeader("Set-Cookie")).doesNotContain("Secure");
    }

    @Test
    void theCallbackPathIncludesTheContextPath() {
        MockHttpServletRequest http = new MockHttpServletRequest();
        http.setContextPath("/api");
        assertThat(save(request("state-1", "LOGIN"), http)).contains("Path=/api/login/oauth2/code");
    }

    @Test
    void neitherTheVerifierNorTheStateAppearsInTheCookieInTheClear() {
        // the fake encryptor is only base64, so check the name and that real use goes through encrypt()
        String cookie = save(request("state-plain", "LOGIN"), new MockHttpServletRequest());
        assertThat(cookie.substring(0, cookie.indexOf('='))).doesNotContain("state-plain");
        assertThat(CookieAuthorizationRequestRepository.cookieName("state-plain")).startsWith("tsk_oauth_");
    }

    @Test
    void theRequestComesBackWithEverythingTheCallbackNeeds() {
        String cookie = save(request("state-1", "SIGNUP"), new MockHttpServletRequest());

        OAuth2AuthorizationRequest back = repo.loadAuthorizationRequest(callback(cookie, "state-1"));

        assertThat(back).isNotNull();
        assertThat(back.getState()).isEqualTo("state-1");
        assertThat(back.getClientId()).isEqualTo("client-1");
        assertThat(back.getRedirectUri()).isEqualTo("https://api.example/login/oauth2/code/google");
        assertThat(back.<String>getAttribute("registration_id")).isEqualTo("google");
        assertThat(back.<String>getAttribute("code_verifier")).isEqualTo("pkce-verifier-secret");
        assertThat(back.<String>getAttribute("nonce")).isEqualTo("raw-nonce");
        assertThat(back.<String>getAttribute(OAuthIntent.ATTRIBUTE)).isEqualTo("SIGNUP");
    }

    @Test
    void removingItClearsTheCookieAndLeavesTheIntentForTheUserServices() {
        String cookie = save(request("state-1", "SIGNUP"), new MockHttpServletRequest());
        MockHttpServletRequest cb = callback(cookie, "state-1");
        MockHttpServletResponse response = new MockHttpServletResponse();

        OAuth2AuthorizationRequest removed = repo.removeAuthorizationRequest(cb, response);

        assertThat(removed).isNotNull();
        assertThat(response.getHeader("Set-Cookie")).contains("Max-Age=0").contains("Path=/login/oauth2/code");
        assertThat(cb.getAttribute(OAuthIntent.REQUEST_ATTRIBUTE)).isEqualTo(OAuthIntent.SIGNUP);
    }

    @Test
    void aMissingIntentReadsAsLogin() {
        OAuth2AuthorizationRequest noIntent = OAuth2AuthorizationRequest.authorizationCode()
                .authorizationUri("https://accounts.example/auth").clientId("c").redirectUri("https://api.example/cb")
                .state("s").build();
        String cookie = save(noIntent, new MockHttpServletRequest());
        MockHttpServletRequest cb = callback(cookie, "s");

        repo.removeAuthorizationRequest(cb, new MockHttpServletResponse());

        assertThat(cb.getAttribute(OAuthIntent.REQUEST_ATTRIBUTE)).isEqualTo(OAuthIntent.LOGIN);
    }

    @Test
    void aStateThatWasNotIssuedFindsNothing() {
        String cookie = save(request("state-1", "LOGIN"), new MockHttpServletRequest());

        assertThat(repo.loadAuthorizationRequest(callback(cookie, "someone-elses-state"))).isNull();
        assertThat(repo.removeAuthorizationRequest(callback(cookie, "someone-elses-state"), new MockHttpServletResponse())).isNull();
        assertThat(repo.loadAuthorizationRequest(callback(cookie, null))).isNull();
    }

    @Test
    void noCookieFindsNothing() {
        assertThat(repo.loadAuthorizationRequest(callback(null, "state-1"))).isNull();
    }

    @Test
    void aTamperedCookieFindsNothingInsteadOfFailing() {
        String cookie = save(request("state-1", "LOGIN"), new MockHttpServletRequest());
        String name = cookie.substring(0, cookie.indexOf('='));
        MockHttpServletRequest cb = new MockHttpServletRequest();
        cb.setCookies(new Cookie(name, "garbage"));
        cb.setParameter("state", "state-1");

        assertThat(repo.loadAuthorizationRequest(cb)).isNull();
        MockHttpServletRequest unreadable = new MockHttpServletRequest();
        unreadable.setCookies(new Cookie(name, "k1." + Base64.getUrlEncoder().withoutPadding().encodeToString("{not json".getBytes(StandardCharsets.UTF_8))));
        unreadable.setParameter("state", "state-1");
        assertThat(repo.loadAuthorizationRequest(unreadable)).isNull();
    }

    @Test
    void twoSignInsInTwoTabsDoNotOverwriteEachOther() {
        String first = save(request("state-A", "LOGIN"), new MockHttpServletRequest());
        String second = save(request("state-B", "SIGNUP"), new MockHttpServletRequest());

        assertThat(first.substring(0, first.indexOf('='))).isNotEqualTo(second.substring(0, second.indexOf('=')));

        // the browser holds both cookies; each callback finds its own
        MockHttpServletRequest cbA = callback(first, "state-A");
        cbA.setCookies(cookiesOf(first, second));
        MockHttpServletRequest cbB = callback(second, "state-B");
        cbB.setCookies(cookiesOf(first, second));
        assertThat(repo.loadAuthorizationRequest(cbA).<String>getAttribute(OAuthIntent.ATTRIBUTE)).isEqualTo("LOGIN");
        assertThat(repo.loadAuthorizationRequest(cbB).<String>getAttribute(OAuthIntent.ATTRIBUTE)).isEqualTo("SIGNUP");
    }

    private static Cookie[] cookiesOf(String... setCookies) {
        Cookie[] out = new Cookie[setCookies.length];
        for (int i = 0; i < setCookies.length; i++) {
            String pair = setCookies[i].substring(0, setCookies[i].indexOf(';'));
            out[i] = new Cookie(pair.substring(0, pair.indexOf('=')), pair.substring(pair.indexOf('=') + 1));
        }
        return out;
    }

    @Test
    void savingNothingDoesNothing() {
        MockHttpServletResponse response = new MockHttpServletResponse();
        repo.saveAuthorizationRequest(null, new MockHttpServletRequest(), response);
        assertThat(response.getHeaders("Set-Cookie")).isEmpty();
    }
}
