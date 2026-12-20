package dev.tsk.auth.provider.oauth2;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthStateStore;
import dev.tsk.auth.core.port.CookieEncryptor;
import dev.tsk.auth.core.port.IdentityStore;
import dev.tsk.auth.core.port.PostRegistrationHook;
import dev.tsk.auth.core.port.ProviderCatalog;
import dev.tsk.auth.core.port.SessionStore;
import dev.tsk.auth.core.port.TokenService;
import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.core.user.UserType;
import dev.tsk.auth.core.util.AuthCookies;
import dev.tsk.auth.provider.oauth2.mapper.GoogleAttributeMapper;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.jwt.JwtDecoderFactory;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

/** Every social-login piece is created by default, and each one steps aside for an application's own bean. */
class OAuth2AutoConfigurationTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(OAuth2AutoConfiguration.class))
            .withBean(UserStore.class, () -> mock(UserStore.class))
            .withBean(IdentityStore.class, () -> mock(IdentityStore.class))
            .withBean(UserType.class, () -> mock(UserType.class))
            .withBean(PostRegistrationHook.class, () -> mock(PostRegistrationHook.class))
            .withBean(TokenService.class, () -> mock(TokenService.class))
            .withBean(SessionStore.class, () -> mock(SessionStore.class))
            .withBean(CookieEncryptor.class, () -> mock(CookieEncryptor.class))
            .withBean(AuthEventPublisher.class, () -> mock(AuthEventPublisher.class))
            .withBean(AuthStateStore.class, () -> mock(AuthStateStore.class))
            .withBean(ObjectMapper.class, ObjectMapper::new)
            .withBean(AuthCookies.class, () -> new AuthCookies("_rf", "_sid", "/v1/auth", "/", true, "Strict", null));

    @Test
    void everyPieceIsCreatedByDefault() {
        runner.withPropertyValues("tsk.auth.providers.oauth2.id-token-clock-skew-seconds=30").run(ctx -> {
            assertThat(ctx).hasNotFailed();
            assertThat(ctx).hasSingleBean(ExternalIdentityResolver.class).hasSingleBean(AccountLinkPolicy.class)
                    .hasSingleBean(ProviderCatalog.class).hasSingleBean(GoogleAttributeMapper.class)
                    .hasBean("tskOAuth2AuthorizationRequestRepository").hasBean("tskOAuth2AuthorizationRequestResolver")
                    .hasBean("tskOAuth2AuthorizedClientRepository").hasBean("tskOidcUserService")
                    .hasBean("tskOAuth2UserService");
            assertThat(ctx.getBean(AuthenticationSuccessHandler.class)).isInstanceOf(OAuth2SuccessHandler.class);
            assertThat(ctx.getBean(AuthenticationFailureHandler.class)).isInstanceOf(OAuth2FailureHandler.class);

            var clients = ctx.getBean("tskOAuth2AuthorizedClientRepository",
                    org.springframework.security.oauth2.client.web.OAuth2AuthorizedClientRepository.class);
            assertThat((Object) clients.loadAuthorizedClient("google", null, null)).as("nothing is kept").isNull();
            clients.saveAuthorizedClient(null, null, null, null);
            clients.removeAuthorizedClient("google", null, null, null);

            @SuppressWarnings("unchecked")
            JwtDecoderFactory<ClientRegistration> decoders = ctx.getBean("tskOidcIdTokenDecoderFactory", JwtDecoderFactory.class);
            assertThat(decoders.createDecoder(ClientRegistration.withRegistrationId("google")
                    .clientId("c").clientSecret("s").authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                    .redirectUri("https://app/cb").authorizationUri("https://idp/a").tokenUri("https://idp/t")
                    .jwkSetUri("https://idp/jwks").issuerUri("https://idp").build())).isNotNull();
        });
    }

    @Test
    void anApplicationsOwnBeansWin() {
        GoogleAttributeMapper ownMapper = new GoogleAttributeMapper();
        AuthenticationSuccessHandler ownSuccess = (req, res, auth) -> { };
        runner.withBean(GoogleAttributeMapper.class, () -> ownMapper)
                .withBean(AuthenticationSuccessHandler.class, () -> ownSuccess)
                .run(ctx -> {
                    assertThat(ctx.getBean(GoogleAttributeMapper.class)).isSameAs(ownMapper);
                    assertThat(ctx.getBean(AuthenticationSuccessHandler.class)).isSameAs(ownSuccess);
                });
    }
}
