package dev.tsk.auth.autoconfigure;

import dev.tsk.auth.autoconfigure.security.JwtAuthFilter;
import dev.tsk.auth.core.port.TskAuthFilter;
import org.springframework.beans.factory.BeanFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserRequest;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserRequest;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserService;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;

/**
 * Production chain with OAuth2 — active when spring-security-oauth2-client IS
 * on the classpath. The authorization_code flow keeps its in-flight request in an encrypted cookie
 * (tskOAuth2AuthorizationRequestRepository), so the chain stays stateless: no HTTP session, no sticky sessions,
 * and the callback can land on any instance. A replacement repository bean that needs a session gets IF_REQUIRED.
 *
 * Kept in its own class so Spring never tries to load OAuth2UserService
 * during class introspection when the dep is absent (NoClassDefFoundError pattern).
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnProperty(prefix = "tsk.auth.security", name = "enabled",
        havingValue = "true", matchIfMissing = true)
@ConditionalOnClass(name = "org.springframework.security.oauth2.client.userinfo.OAuth2UserService")
class AuthOAuth2SecurityChainConfiguration {

    private static final org.slf4j.Logger log = org.slf4j.LoggerFactory.getLogger(AuthSecurityAutoConfiguration.class);

    @Bean("tskAuthSecurityFilterChain")
    @Order(10)
    @ConditionalOnMissingBean(name = "tskAuthSecurityFilterChain")
    public SecurityFilterChain tskAuthSecurityFilterChain(
            HttpSecurity http,
            AuthProperties props,
            ObjectProvider<JwtAuthFilter> jwtAuthFilterProvider,
            ObjectProvider<TskAuthFilter> tskAuthFilterProvider,
            ObjectProvider<ClientRegistrationRepository> clientRegProvider,
            BeanFactory beanFactory) throws Exception {

        OAuth2UserService<OAuth2UserRequest, OAuth2User> oAuth2UserService = null;
        OAuth2UserService<OidcUserRequest, OidcUser> oidcUserService = null;
        AuthenticationSuccessHandler successHandler = null;
        AuthenticationFailureHandler failureHandler = null;
        try {
            //noinspection unchecked
            oAuth2UserService = beanFactory.getBean("tskOAuth2UserService", OAuth2UserService.class);
        } catch (Exception ignored) {}
        try {
            //noinspection unchecked
            oidcUserService = beanFactory.getBean("tskOidcUserService", OAuth2UserService.class);
        } catch (Exception ignored) {}
        try {
            successHandler = beanFactory.getBean(AuthenticationSuccessHandler.class);
        } catch (Exception ignored) {}
        try {
            failureHandler = beanFactory.getBean(AuthenticationFailureHandler.class);
        } catch (Exception ignored) {}
        org.springframework.security.oauth2.client.web.AuthorizationRequestRepository<
                org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest> requestRepository = null;
        org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestResolver requestResolver = null;
        org.springframework.security.oauth2.client.web.OAuth2AuthorizedClientRepository clientRepository = null;
        try {
            //noinspection unchecked
            requestRepository = beanFactory.getBean("tskOAuth2AuthorizationRequestRepository",
                    org.springframework.security.oauth2.client.web.AuthorizationRequestRepository.class);
        } catch (Exception ignored) {}
        try {
            requestResolver = beanFactory.getBean("tskOAuth2AuthorizationRequestResolver",
                    org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestResolver.class);
        } catch (Exception ignored) {}
        try {
            clientRepository = beanFactory.getBean("tskOAuth2AuthorizedClientRepository",
                    org.springframework.security.oauth2.client.web.OAuth2AuthorizedClientRepository.class);
        } catch (Exception ignored) {}
        log.info("[tsk-auth] AuthSecurityAutoConfiguration: oAuth2UserService={}, oidcUserService={}, successHandler={}, failureHandler={}",
                oAuth2UserService != null ? oAuth2UserService.getClass().getSimpleName() : "null",
                oidcUserService != null ? oidcUserService.getClass().getSimpleName() : "null",
                successHandler != null ? successHandler.getClass().getSimpleName() : "null",
                failureHandler != null ? failureHandler.getClass().getSimpleName() : "null");

        boolean hasOAuth2 = oAuth2UserService != null || oidcUserService != null;
        // Stateless unless a replacement authorization-request repository needs the HTTP session.
        SessionCreationPolicy sessionPolicy = hasOAuth2 && requestRepository == null
                ? SessionCreationPolicy.IF_REQUIRED
                : SessionCreationPolicy.STATELESS;

        AuthSecurityAutoConfiguration.applyCommonConfig(http, props, jwtAuthFilterProvider, tskAuthFilterProvider, sessionPolicy);

        // Spring's oauth2Login() fails the whole application at startup when there is no
        // ClientRegistrationRepository at all. That happens when the OAuth2 modules are on the classpath but no
        // provider is configured and auth-provider-oidc (which supplies an, possibly empty, repository) is absent.
        // Social login is simply not switched on then, instead of the application refusing to start.
        if (hasOAuth2 && clientRegProvider.getIfAvailable() == null) {
            org.slf4j.LoggerFactory.getLogger(AuthSecurityAutoConfiguration.class).warn(
                    "[tsk-auth] Social login is NOT enabled: no ClientRegistrationRepository exists. Add " +
                    "auth-provider-oidc and configure idp.<id>.* to enable a provider.");
        }
        if (hasOAuth2 && clientRegProvider.getIfAvailable() != null) {
            final OAuth2UserService<OAuth2UserRequest, OAuth2User> svc = oAuth2UserService;
            final OAuth2UserService<OidcUserRequest, OidcUser> oidcSvc = oidcUserService;
            final AuthenticationSuccessHandler sh = successHandler;
            final AuthenticationFailureHandler fh = failureHandler;
            final ClientRegistrationRepository clientRegRepo = clientRegProvider.getIfAvailable();
            final org.springframework.security.oauth2.client.web.AuthorizationRequestRepository<
                    org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest> requestRepo = requestRepository;
            final org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestResolver requestRes = requestResolver;
            final org.springframework.security.oauth2.client.web.OAuth2AuthorizedClientRepository clientRepo = clientRepository;
            dev.tsk.auth.core.port.ProviderCatalog catalog =
                    beanFactory.getBeanProvider(dev.tsk.auth.core.port.ProviderCatalog.class).getIfAvailable();
            if (catalog != null) {
                AuthProperties.OAuth2 oauthProps = props.getProviders().getOauth2();
                http.addFilterBefore(new dev.tsk.auth.autoconfigure.security.UnavailableProviderFilter(catalog,
                                oauthProps.getRedirectBaseUrl(), oauthProps.getLoginPage(), oauthProps.getSignupPage()),
                        org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestRedirectFilter.class);
            }
            http.oauth2Login(oauth2 -> {
                if (clientRepo != null) oauth2.authorizedClientRepository(clientRepo);
                oauth2.userInfoEndpoint(ui -> {
                    if (svc != null) ui.userService(svc);
                    if (oidcSvc != null) ui.oidcUserService(oidcSvc);
                });
                if (sh != null) oauth2.successHandler(sh);
                if (fh != null) oauth2.failureHandler(fh);
                // Adds the configured 'prompt' parameter to every authorization redirect
                // (default: select_account). Set tsk.auth.providers.oauth2.authorization-prompt
                // to a different value or blank to disable.
                String prompt = props.getProviders().getOauth2().getAuthorizationPrompt();
                if (requestRes != null || requestRepo != null) {
                    oauth2.authorizationEndpoint(ep -> {
                        if (requestRes != null) ep.authorizationRequestResolver(requestRes);
                        if (requestRepo != null) ep.authorizationRequestRepository(requestRepo);
                    });
                } else if (clientRegRepo != null && prompt != null && !prompt.isBlank()) {
                    DefaultOAuth2AuthorizationRequestResolver resolver =
                            new DefaultOAuth2AuthorizationRequestResolver(
                                    clientRegRepo, "/oauth2/authorization");
                    resolver.setAuthorizationRequestCustomizer(
                            c -> c.additionalParameters(p -> p.put("prompt", prompt)));
                    oauth2.authorizationEndpoint(
                            ep -> ep.authorizationRequestResolver(resolver));
                }
            });
        }

        return http.build();
    }
}
