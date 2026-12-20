package dev.tsk.auth.autoconfigure;

import jakarta.servlet.Filter;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.support.StaticListableBeanFactory;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.AuthorizationRequestRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.test.context.junit.jupiter.web.SpringJUnitWebConfig;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

/**
 * The real OAuth branch of tsk-auth's security chain. Starting a provider sign-in must not create an HTTP session when
 * tsk-auth's cookie-based request store is in use (so any instance can finish it, and no sticky sessions are needed),
 * and must still work with a session when a developer replaces that store with one that needs it.
 */
class OAuthChainStatelessTest {

    private static final ClientRegistration GOOGLE = ClientRegistration.withRegistrationId("google")
            .clientId("client-1").clientSecret("secret")
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .redirectUri("{baseUrl}/login/oauth2/code/{registrationId}")
            .scope("openid", "email")
            .authorizationUri("https://accounts.example/auth")
            .tokenUri("https://accounts.example/token")
            .userNameAttributeName("sub")
            .build();

    /** Remembers what was saved, the way a store that is not the HTTP session would. */
    static class RecordingRepository implements AuthorizationRequestRepository<OAuth2AuthorizationRequest> {
        final List<OAuth2AuthorizationRequest> saved = new ArrayList<>();
        @Override public OAuth2AuthorizationRequest loadAuthorizationRequest(HttpServletRequest request) { return null; }
        @Override public void saveAuthorizationRequest(OAuth2AuthorizationRequest r, HttpServletRequest request, HttpServletResponse response) { saved.add(r); }
        @Override public OAuth2AuthorizationRequest removeAuthorizationRequest(HttpServletRequest request, HttpServletResponse response) { return null; }
    }

    private static SecurityFilterChain chain(HttpSecurity http, ObjectProvider<ClientRegistrationRepository> registrations,
                                             Map<String, Object> extraBeans) throws Exception {
        Map<String, Object> beans = new LinkedHashMap<>();
        beans.put("tskOAuth2UserService", mock(org.springframework.security.oauth2.client.userinfo.OAuth2UserService.class));
        beans.put("success", mock(AuthenticationSuccessHandler.class));
        beans.put("failure", mock(AuthenticationFailureHandler.class));
        beans.putAll(extraBeans);
        var factory = new StaticListableBeanFactory(beans);
        return new AuthOAuth2SecurityChainConfiguration().tskAuthSecurityFilterChain(http, new AuthProperties(),
                new StaticListableBeanFactory().getBeanProvider(dev.tsk.auth.autoconfigure.security.JwtAuthFilter.class),
                new StaticListableBeanFactory().getBeanProvider(dev.tsk.auth.core.port.TskAuthFilter.class),
                registrations, factory);
    }

    private static MvcResult startSignIn(WebApplicationContext ctx) throws Exception {
        MockMvc mvc = MockMvcBuilders.webAppContextSetup(ctx)
                .addFilters(ctx.getBean("springSecurityFilterChain", Filter.class)).build();
        return mvc.perform(get("/oauth2/authorization/google").param("intent", "signup")).andReturn();
    }

    @Nested
    @SpringJUnitWebConfig(WithCookieStore.Config.class)
    class WithCookieStore {
        static final RecordingRepository REPO = new RecordingRepository();

        @Configuration @EnableWebMvc @EnableWebSecurity
        static class Config {
            @Bean ClientRegistrationRepository registrations() { return new InMemoryClientRegistrationRepository(GOOGLE); }

            @Bean SecurityFilterChain chain(HttpSecurity http, ObjectProvider<ClientRegistrationRepository> registrations) throws Exception {
                return OAuthChainStatelessTest.chain(http, registrations, Map.of("tskOAuth2AuthorizationRequestRepository", REPO));
            }
        }

        @Autowired WebApplicationContext ctx;

        @Test
        void startingASignInSendsTheBrowserToTheProviderWithoutCreatingASession() throws Exception {
            REPO.saved.clear();
            MvcResult result = startSignIn(ctx);

            assertThat(result.getResponse().getRedirectedUrl()).startsWith("https://accounts.example/auth?");
            assertThat(REPO.saved).as("the request went to tsk-auth's store").hasSize(1);
            assertThat(result.getRequest().getSession(false)).as("no HTTP session, so no sticky sessions").isNull();
            assertThat(result.getResponse().getHeaders("Set-Cookie")).noneMatch(c -> c.startsWith("JSESSIONID"));
        }
    }

    @Nested
    @SpringJUnitWebConfig(WithCatalog.Config.class)
    class WithCatalog {
        /** Only GitHub is live: Google was switched off (or never set up). */
        static final dev.tsk.auth.core.port.ProviderCatalog ONLY_GITHUB =
                () -> java.util.List.of(new dev.tsk.auth.core.model.ExternalProvider("github", "GitHub", "oauth2"));

        @Configuration @EnableWebMvc @EnableWebSecurity
        static class Config {
            @Bean ClientRegistrationRepository registrations() { return new InMemoryClientRegistrationRepository(GOOGLE); }

            @Bean SecurityFilterChain chain(HttpSecurity http, ObjectProvider<ClientRegistrationRepository> registrations) throws Exception {
                return OAuthChainStatelessTest.chain(http, registrations, Map.of("catalog", ONLY_GITHUB));
            }
        }

        @Autowired WebApplicationContext ctx;

        @Test
        void aLinkForAProviderThatIsNotLiveGoesBackToTheLoginPageInsteadOfToTheProvider() throws Exception {
            MvcResult result = startSignIn(ctx);

            assertThat(result.getResponse().getRedirectedUrl())
                    .isEqualTo("http://localhost:4200/auth/signup?reason=provider_unavailable&provider=google");
        }
    }

    @Nested
    @SpringJUnitWebConfig(WithoutCookieStore.Config.class)
    class WithoutCookieStore {
        @Configuration @EnableWebMvc @EnableWebSecurity
        static class Config {
            @Bean ClientRegistrationRepository registrations() { return new InMemoryClientRegistrationRepository(GOOGLE); }

            @Bean SecurityFilterChain chain(HttpSecurity http, ObjectProvider<ClientRegistrationRepository> registrations) throws Exception {
                return OAuthChainStatelessTest.chain(http, registrations, Map.of());
            }
        }

        @Autowired WebApplicationContext ctx;

        @Test
        void withoutTheCookieStoreSpringsSessionBasedOneStillWorks() throws Exception {
            MvcResult result = startSignIn(ctx);

            assertThat(result.getResponse().getRedirectedUrl()).startsWith("https://accounts.example/auth?");
            assertThat(result.getRequest().getSession(false)).as("the default store keeps the request in the session").isNotNull();
        }
    }
}
