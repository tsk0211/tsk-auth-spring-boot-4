package dev.tsk.auth.autoconfigure.security;

import dev.tsk.auth.core.model.ExternalProvider;
import dev.tsk.auth.core.port.ProviderCatalog;
import jakarta.servlet.FilterChain;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

class UnavailableProviderFilterTest {

    private static final ProviderCatalog ONLY_GITHUB = () -> List.of(new ExternalProvider("github", "GitHub", "oauth2"));
    private final UnavailableProviderFilter filter =
            new UnavailableProviderFilter(ONLY_GITHUB, "https://app.example", "/auth/login", "/auth/signup");

    private MockHttpServletResponse run(MockHttpServletRequest request, FilterChain chain) throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();
        filter.doFilter(request, response, chain);
        return response;
    }

    private static MockHttpServletRequest get(String path) {
        return new MockHttpServletRequest("GET", path);
    }

    @Test
    void aLiveProviderPassesThroughToSpring() throws Exception {
        FilterChain chain = mock(FilterChain.class);
        MockHttpServletRequest request = get("/oauth2/authorization/github");

        MockHttpServletResponse response = run(request, chain);

        verify(chain).doFilter(request, response);
        assertThat(response.getRedirectedUrl()).isNull();
    }

    @Test
    void aStaleLoginButtonGoesBackToTheLoginPage() throws Exception {
        FilterChain chain = mock(FilterChain.class);

        MockHttpServletResponse response = run(get("/oauth2/authorization/google"), chain);

        assertThat(response.getRedirectedUrl()).isEqualTo("https://app.example/auth/login?reason=provider_unavailable&provider=google");
        verifyNoInteractions(chain);
    }

    @Test
    void aStaleSignUpButtonGoesBackToTheSignUpPage() throws Exception {
        MockHttpServletRequest request = get("/oauth2/authorization/google");
        request.setParameter("intent", "signup");

        assertThat(run(request, mock(FilterChain.class)).getRedirectedUrl())
                .isEqualTo("https://app.example/auth/signup?reason=provider_unavailable&provider=google");
    }

    @Test
    void theProvidersReturnIsHandledToo() throws Exception {
        FilterChain chain = mock(FilterChain.class);

        MockHttpServletResponse response = run(get("/login/oauth2/code/google"), chain);

        assertThat(response.getRedirectedUrl()).startsWith("https://app.example/auth/login?reason=provider_unavailable");
        verifyNoInteractions(chain);
    }

    @Test
    void aProviderThatWasNeverSetUpIsTreatedTheSame() throws Exception {
        assertThat(run(get("/oauth2/authorization/made-up"), mock(FilterChain.class)).getRedirectedUrl())
                .endsWith("reason=provider_unavailable&provider=made-up");
    }

    @Test
    void theIdIsEncodedInTheRedirect() throws Exception {
        assertThat(run(get("/oauth2/authorization/a%26b"), mock(FilterChain.class)).getRedirectedUrl()).doesNotContain("&b");
        MockHttpServletRequest request = get("/oauth2/authorization/a b");
        assertThat(run(request, mock(FilterChain.class)).getRedirectedUrl()).endsWith("provider=a+b");
    }

    @Test
    void theContextPathIsIgnoredWhenMatching() throws Exception {
        MockHttpServletRequest request = get("/api/oauth2/authorization/google");
        request.setContextPath("/api");

        assertThat(run(request, mock(FilterChain.class)).getRedirectedUrl()).contains("provider=google");
    }

    @Test
    void everythingElseIsLeftAlone() throws Exception {
        for (String path : new String[] {"/v1/auth/sessions", "/v1/auth/providers", "/oauth2/authorization", "/oauth2/authorization/google/extra",
                "/login/oauth2/code", "/other/oauth2/authorization/google"}) {
            FilterChain chain = mock(FilterChain.class);
            MockHttpServletRequest request = get(path);
            MockHttpServletResponse response = run(request, chain);

            verify(chain).doFilter(request, response);
            assertThat(response.getRedirectedUrl()).as(path).isNull();
        }
    }
}
