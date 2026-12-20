package dev.tsk.auth.provider.oauth2;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.core.authz.rbac.RolePermissionPort;
import dev.tsk.auth.core.authz.rebac.RelationshipPort;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.CookieEncryptor;
import dev.tsk.auth.core.port.PostRegistrationHook;
import dev.tsk.auth.core.port.SessionStore;
import dev.tsk.auth.core.port.TokenService;
import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.core.user.UserType;
import dev.tsk.auth.provider.oauth2.mapper.*;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.security.oauth2.client.oidc.authentication.OidcIdTokenDecoderFactory;
import org.springframework.security.oauth2.client.oidc.authentication.OidcIdTokenValidator;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserRequest;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserRequest;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserService;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.security.oauth2.jwt.JwtDecoderFactory;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;

import java.time.Duration;
import java.util.List;

/**
 * Registers OAuth2 provider beans when spring-security-oauth2-client is on the classpath.
 *
 * The security chain in auth-autoconfigure detects these beans via ObjectProvider
 * and adds oauth2Login() conditionally — no direct coupling between the two modules.
 *
 * Provider registration (client-id, client-secret) stays in Spring's standard config:
 *   spring.security.oauth2.client.registration.*
 *
 * Must run after AuthAutoConfiguration so that UserStore, TokenService, SessionStore,
 * CookieEncryptor, and AuthEventPublisher are already registered before this class is
 * evaluated. Without @AutoConfigureAfter, @ConditionalOnBean sees an empty context and
 * skips all beans here — causing the SecurityFilterChain to never call oauth2Login(),
 * which means /oauth2/authorization/** and /login/oauth2/code/** return 404.
 */
@AutoConfiguration(afterName = "dev.tsk.auth.autoconfigure.AuthAutoConfiguration")
@ConditionalOnClass(OAuth2UserService.class)
public class OAuth2AutoConfiguration {

    private static final Logger log = LoggerFactory.getLogger(OAuth2AutoConfiguration.class);

    @Value("${tsk.auth.providers.oauth2.redirect-base-url:http://localhost:4200}")
    private String redirectBaseUrl;

    /** Frontend page for someone who tried to sign up with a provider but already has an account. */
    @Value("${tsk.auth.providers.oauth2.login-page:/auth/login}")
    private String loginPage;

    /** Frontend page for someone who tried to log in with a provider but has no account yet. */
    @Value("${tsk.auth.providers.oauth2.signup-page:/auth/signup}")
    private String signupPage;

    @Value("${tsk.auth.providers.oauth2.authorization-prompt:select_account}")
    private String authorizationPrompt;

    /**
     * ID token {@code iat}/{@code exp}/{@code nbf} tolerance, in seconds. Spring Security's own
     * default is 60s ({@link OidcIdTokenValidator}'s built-in clock skew); exposed here as a
     * config knob because the failure mode when it's too tight — "invalid_id_token: ... iat=...
     * is in the future" on hosts whose clock has drifted a bit past that window (common on
     * containers/VMs without NTP) — is confusing to debug and otherwise requires hand-rolling this
     * whole bean just to change one number. The real fix is keeping the host clock in sync; this
     * is a documented escape hatch, not a substitute for that.
     */
    @Value("${tsk.auth.providers.oauth2.id-token-clock-skew-seconds:60}")
    private long idTokenClockSkewSeconds;

    // ── Attribute Mappers ─────────────────────────────────────────────────────

    @Bean @ConditionalOnMissingBean(GoogleAttributeMapper.class)
    public GoogleAttributeMapper googleAttributeMapper() { return new GoogleAttributeMapper(); }

    @Bean @ConditionalOnMissingBean(GithubAttributeMapper.class)
    public GithubAttributeMapper githubAttributeMapper() { return new GithubAttributeMapper(); }

    @Bean @ConditionalOnMissingBean(FacebookAttributeMapper.class)
    public FacebookAttributeMapper facebookAttributeMapper() { return new FacebookAttributeMapper(); }

    // ── Core OAuth2 Beans ─────────────────────────────────────────────────────

    /** Which providers can be used right now: registered with Spring and not switched off. Read at startup. */
    @Bean
    @ConditionalOnMissingBean(dev.tsk.auth.core.port.ProviderCatalog.class)
    public dev.tsk.auth.core.port.ProviderCatalog tskProviderCatalog(
            ObjectProvider<org.springframework.security.oauth2.client.registration.ClientRegistrationRepository> registrations,
            org.springframework.core.env.Environment env) {
        return new RegistrationProviderCatalog(registrations, env);
    }

    /** The one decision point for "which of our users is this external account": shared by the OAuth2 and OIDC services. */
    @Bean
    @ConditionalOnMissingBean(ExternalIdentityResolver.class)
    public ExternalIdentityResolver tskExternalIdentityResolver(
            UserStore userStore,
            dev.tsk.auth.core.port.IdentityStore identityStore,
            UserType userType,
            PostRegistrationHook postRegistrationHook,
            AccountLinkPolicy accountLinkPolicy,
            org.springframework.beans.factory.ObjectProvider<dev.tsk.auth.core.port.AuthEventPublisher> events,
            org.springframework.beans.factory.ObjectProvider<dev.tsk.auth.core.port.EmailAddressPolicy> emailPolicy) {
        ExternalIdentityResolver resolver = new ExternalIdentityResolver(
                userStore, identityStore, userType, postRegistrationHook, accountLinkPolicy);
        resolver.setEventPublisher(events.getIfAvailable());
        resolver.setEmailPolicy(emailPolicy.getIfAvailable());
        return resolver;
    }

    /**
     * Keeps the in-flight authorization request in an encrypted cookie instead of the HTTP session, so the callback can
     * land on any instance and no session is created. See {@link CookieAuthorizationRequestRepository}.
     */
    @Bean(name = "tskOAuth2AuthorizationRequestRepository")
    @ConditionalOnMissingBean(name = "tskOAuth2AuthorizationRequestRepository")
    public org.springframework.security.oauth2.client.web.AuthorizationRequestRepository<
            org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest>
    tskOAuth2AuthorizationRequestRepository(CookieEncryptor cookieEncryptor, dev.tsk.auth.core.util.AuthCookies cookies,
                                            ObjectMapper objectMapper) {
        return new CookieAuthorizationRequestRepository(cookieEncryptor, cookies.secure(), objectMapper);
    }

    /** Builds the redirect to the provider and records whether this is a login or a sign-up ({@code ?intent=}). */
    @Bean(name = "tskOAuth2AuthorizationRequestResolver")
    @ConditionalOnMissingBean(name = "tskOAuth2AuthorizationRequestResolver")
    public org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestResolver tskOAuth2AuthorizationRequestResolver(
            ObjectProvider<org.springframework.security.oauth2.client.registration.ClientRegistrationRepository> registrations) {
        return new IntentAuthorizationRequestResolver(registrations, authorizationPrompt, "/oauth2/authorization");
    }

    /**
     * tsk-auth never calls the provider's API after login, so it keeps none of the provider's tokens. (Spring's default
     * keeps them per user in memory, which only grows.)
     */
    @Bean(name = "tskOAuth2AuthorizedClientRepository")
    @ConditionalOnMissingBean(name = "tskOAuth2AuthorizedClientRepository")
    public org.springframework.security.oauth2.client.web.OAuth2AuthorizedClientRepository tskOAuth2AuthorizedClientRepository() {
        return new org.springframework.security.oauth2.client.web.OAuth2AuthorizedClientRepository() {
            @Override public <T extends org.springframework.security.oauth2.client.OAuth2AuthorizedClient> T loadAuthorizedClient(
                    String registrationId, org.springframework.security.core.Authentication principal,
                    jakarta.servlet.http.HttpServletRequest request) { return null; }
            @Override public void saveAuthorizedClient(org.springframework.security.oauth2.client.OAuth2AuthorizedClient client,
                    org.springframework.security.core.Authentication principal, jakarta.servlet.http.HttpServletRequest request,
                    jakarta.servlet.http.HttpServletResponse response) { }
            @Override public void removeAuthorizedClient(String registrationId, org.springframework.security.core.Authentication principal,
                    jakarta.servlet.http.HttpServletRequest request, jakarta.servlet.http.HttpServletResponse response) { }
        };
    }

    @Bean
    @ConditionalOnMissingBean(name = "tskOidcUserService")
    public OAuth2UserService<OidcUserRequest, OidcUser> tskOidcUserService(
            ExternalIdentityResolver resolver, List<OAuth2AttributeMapper> mappers) {
        log.info("[tsk-auth] OAuth2AutoConfiguration: creating tskOidcUserService");
        return new CustomOidcUserService(resolver, mappers);
    }

    @Bean
    @ConditionalOnMissingBean(name = "tskOAuth2UserService")
    public OAuth2UserService<OAuth2UserRequest, OAuth2User> tskOAuth2UserService(
            ExternalIdentityResolver resolver, List<OAuth2AttributeMapper> mappers) {
        log.info("[tsk-auth] OAuth2AutoConfiguration: creating tskOAuth2UserService");
        return new CustomOAuth2UserService(resolver, mappers);
    }

    /** Decides whether a verified provider login may be attached to an existing same-email account. */
    @Bean
    @ConditionalOnMissingBean(AccountLinkPolicy.class)
    public AccountLinkPolicy accountLinkPolicy(
            org.springframework.beans.factory.ObjectProvider<dev.tsk.auth.core.port.CredentialStore> credentialStore,
            dev.tsk.auth.core.port.IdentityStore identityStore) {
        return new AccountLinkPolicy(credentialStore.getIfAvailable(), identityStore);
    }

    @Bean
    @ConditionalOnMissingBean(AuthenticationSuccessHandler.class)
    public AuthenticationSuccessHandler tskOAuth2SuccessHandler(
            TokenService tokenService,
            SessionStore sessionStore,
            UserStore userStore,
            CookieEncryptor cookieEncryptor,
            AuthEventPublisher eventPublisher,
            ObjectMapper objectMapper,
            ObjectProvider<RelationshipPort> relationshipPortProvider,
            ObjectProvider<RolePermissionPort> rolePermissionPortProvider,
            dev.tsk.auth.core.port.AuthStateStore authStateStore,
            ObjectProvider<dev.tsk.auth.core.mfa.FactorService> factorService,
            ObjectProvider<dev.tsk.auth.core.notify.NewDeviceAlerts> newDeviceAlerts,
            dev.tsk.auth.core.util.AuthCookies cookies,
            ObjectProvider<dev.tsk.auth.core.port.LoginPolicy> loginPolicy,
            ObjectProvider<dev.tsk.auth.core.port.ClientIpResolver> clientIpResolver) {
        OAuth2SuccessHandler handler = new OAuth2SuccessHandler(
                tokenService, sessionStore, userStore, cookieEncryptor,
                eventPublisher, objectMapper,
                relationshipPortProvider.getIfAvailable(), rolePermissionPortProvider.getIfAvailable(),
                authStateStore, factorService.getIfAvailable(),
                cookies, redirectBaseUrl, newDeviceAlerts.getIfAvailable());
        handler.setLoginPolicy(loginPolicy.getIfAvailable());
        handler.setClientIpResolver(clientIpResolver.getIfAvailable());
        return handler;
    }

    @Bean
    @ConditionalOnMissingBean(AuthenticationFailureHandler.class)
    public AuthenticationFailureHandler tskOAuth2FailureHandler() {
        return new OAuth2FailureHandler(redirectBaseUrl, loginPage, signupPage);
    }

    /**
     * Spring Security auto-detects a {@code JwtDecoderFactory<ClientRegistration>} bean and wires
     * it into {@code OidcAuthorizationCodeAuthenticationProvider} in place of the framework
     * default — this is the supported extension point, not a workaround. Only the clock-skew
     * tolerance is customized; issuer/audience/signature validation are untouched.
     */
    @Bean
    @ConditionalOnMissingBean(name = "tskOidcIdTokenDecoderFactory")
    public JwtDecoderFactory<ClientRegistration> tskOidcIdTokenDecoderFactory() {
        OidcIdTokenDecoderFactory factory = new OidcIdTokenDecoderFactory();
        Duration skew = Duration.ofSeconds(idTokenClockSkewSeconds);
        factory.setJwtValidatorFactory(registration -> {
            OidcIdTokenValidator oidcValidator = new OidcIdTokenValidator(registration);
            oidcValidator.setClockSkew(skew);
            OAuth2TokenValidator<org.springframework.security.oauth2.jwt.Jwt> issuerValidator =
                    JwtValidators.createDefaultWithIssuer(registration.getProviderDetails().getIssuerUri());
            return new org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator<>(
                    issuerValidator, oidcValidator);
        });
        return factory;
    }
}
