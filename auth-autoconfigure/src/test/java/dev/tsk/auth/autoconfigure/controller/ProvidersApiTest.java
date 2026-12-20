package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.autoconfigure.security.ClientIpExtractor;
import dev.tsk.auth.autoconfigure.security.InMemoryRateLimiter;
import dev.tsk.auth.core.model.ExternalProvider;
import dev.tsk.auth.core.port.ProviderCatalog;
import org.junit.jupiter.api.Test;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.time.Duration;
import java.util.List;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class ProvidersApiTest {

    private static MockMvc mvc(ProviderCatalog catalog, boolean password) {
        return mvc(catalog, password, 0);
    }

    private static MockMvc mvc(ProviderCatalog catalog, boolean password, int requests) {
        ClientIpExtractor ips = mock(ClientIpExtractor.class);
        when(ips.extract(any())).thenAnswer(inv -> ((jakarta.servlet.http.HttpServletRequest) inv.getArgument(0)).getRemoteAddr());
        return MockMvcBuilders.standaloneSetup(new TskProvidersController(catalog, password,
                new InMemoryRateLimiter(), ips, requests, Duration.ofMinutes(1))).build();
    }

    private static org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder from(String ip) {
        return get("/providers").with(r -> { r.setRemoteAddr(ip); return r; });
    }

    private static final ProviderCatalog GOOGLE_AND_GITHUB = () -> List.of(
            new ExternalProvider("google", "Google", "oidc"), new ExternalProvider("github", "GitHub", "oauth2"));

    @Test
    void listsTheLiveProvidersWithTheLinksALoginAndASignUpPageNeed() throws Exception {
        mvc(GOOGLE_AND_GITHUB, true).perform(get("/providers"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.password").value(true))
                .andExpect(jsonPath("$.providers.length()").value(2))
                .andExpect(jsonPath("$.providers[0].id").value("google"))
                .andExpect(jsonPath("$.providers[0].name").value("Google"))
                .andExpect(jsonPath("$.providers[0].type").value("oidc"))
                .andExpect(jsonPath("$.providers[0].loginPath").value("/oauth2/authorization/google?intent=login"))
                .andExpect(jsonPath("$.providers[0].signupPath").value("/oauth2/authorization/google?intent=signup"))
                .andExpect(jsonPath("$.providers[1].id").value("github"))
                .andExpect(jsonPath("$.providers[1].type").value("oauth2"));
    }

    @Test
    void neverCachedSoARollingRestartShowsUpOnTheNextRequest() throws Exception {
        mvc(GOOGLE_AND_GITHUB, true).perform(get("/providers"))
                .andExpect(header().string("Cache-Control", "no-store"));
    }

    @Test
    void saysWhetherPasswordSignInIsOffered() throws Exception {
        mvc(GOOGLE_AND_GITHUB, false).perform(get("/providers")).andExpect(jsonPath("$.password").value(false));
    }

    @Test
    void anEmptyListIsStillAnAnswerNotAnError() throws Exception {
        mvc(List::of, true).perform(get("/providers"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.providers.length()").value(0))
                .andExpect(jsonPath("$.password").value(true));
    }

    @Test
    void withoutAnOauth2ModuleThereAreNoProvidersAndNoError() throws Exception {
        mvc(null, true).perform(get("/providers"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.providers.length()").value(0));
    }

    @Test
    void aClientOverTheLimitGets429WithRetryAfterAndAnotherIsUnaffected() throws Exception {
        MockMvc mvc = mvc(GOOGLE_AND_GITHUB, true, 3);
        for (int i = 0; i < 3; i++) mvc.perform(from("203.0.113.1")).andExpect(status().isOk());

        mvc.perform(from("203.0.113.1"))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().exists("Retry-After"))
                .andExpect(jsonPath("$.retryAfterSeconds").isNumber());
        mvc.perform(from("203.0.113.2")).andExpect(status().isOk());
    }

    @Test
    void zeroSwitchesTheLimitOff() throws Exception {
        MockMvc mvc = mvc(GOOGLE_AND_GITHUB, true, 0);
        for (int i = 0; i < 200; i++) mvc.perform(from("203.0.113.1")).andExpect(status().isOk());
    }

    @Test
    void theBodyNeverContainsAnythingSecret() throws Exception {
        String body = mvc(GOOGLE_AND_GITHUB, true).perform(get("/providers")).andReturn().getResponse().getContentAsString();
        org.assertj.core.api.Assertions.assertThat(body).doesNotContainIgnoringCase("secret").doesNotContainIgnoringCase("clientId");
    }

    @Test
    void listsTheSecondFactorTypesASettingsPageCanOffer() throws Exception {
        dev.tsk.auth.core.mfa.FactorService factors = mock(dev.tsk.auth.core.mfa.FactorService.class);
        when(factors.supportedTypes()).thenReturn(java.util.Set.of("WEBAUTHN", "TOTP"));
        ClientIpExtractor ips = mock(ClientIpExtractor.class);
        TskProvidersController controller = new TskProvidersController(GOOGLE_AND_GITHUB, true,
                new InMemoryRateLimiter(), ips, 0, Duration.ofMinutes(1));
        controller.setFactorService(() -> factors);
        MockMvcBuilders.standaloneSetup(controller).build().perform(get("/providers"))
                .andExpect(jsonPath("$.factorTypes[0]").value("TOTP"))
                .andExpect(jsonPath("$.factorTypes[1]").value("WEBAUTHN"));
    }

    @Test
    void noMfaModuleMeansNoFactorTypes() throws Exception {
        mvc(GOOGLE_AND_GITHUB, true).perform(get("/providers")).andExpect(jsonPath("$.factorTypes.length()").value(0));
    }
}
