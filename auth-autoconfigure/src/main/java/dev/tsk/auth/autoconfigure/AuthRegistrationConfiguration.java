package dev.tsk.auth.autoconfigure;

import dev.tsk.auth.autoconfigure.controller.AccountApi;
import dev.tsk.auth.autoconfigure.controller.TskAccountController;
import dev.tsk.auth.autoconfigure.controller.TskRegistrationController;
import dev.tsk.auth.autoconfigure.controller.TskProvidersController;
import dev.tsk.auth.autoconfigure.controller.TskUsernameController;
import dev.tsk.auth.autoconfigure.controller.ProvidersApi;
import dev.tsk.auth.autoconfigure.controller.RegistrationApi;
import dev.tsk.auth.autoconfigure.controller.UsernameApi;
import dev.tsk.auth.autoconfigure.registration.RegistrationService;
import dev.tsk.auth.autoconfigure.security.ClientIpExtractor;
import dev.tsk.auth.core.id.IdAssigner;
import dev.tsk.auth.core.port.*;
import dev.tsk.auth.core.user.UserType;
import dev.tsk.auth.core.port.CredentialStore;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/** Part of {@link AuthAutoConfiguration}: Sign-up, username and provider endpoints, and the account endpoint. */
@Configuration(proxyBeanMethods = false)
class AuthRegistrationConfiguration {

    // ── Registration ──────────────────────────────────────────────────────────

    @Bean
    @ConditionalOnMissingBean(dev.tsk.auth.core.port.PostRegistrationHook.class)
    public dev.tsk.auth.core.port.PostRegistrationHook defaultPostRegistrationHook(
            org.springframework.beans.factory.ObjectProvider<dev.tsk.auth.core.authz.rebac.RelationshipPort> relationshipStoreProvider,
            AuthProperties props) {
        // Default: grant tsk.auth.bootstrap.default-role (USER unless configured otherwise) as a
        // GLOBAL-scope relationship so every new account — local, OAuth2, or OIDC — holds at least
        // one role from creation. Consuming apps override with their own @Bean PostRegistrationHook
        // to grant resource-scoped relationships instead/in addition, send a welcome email, etc.
        dev.tsk.auth.core.authz.rebac.RelationshipPort relationshipPort = relationshipStoreProvider.getIfAvailable();
        String defaultRole = props.getBootstrap().getDefaultRole();
        return user -> {
            if (relationshipPort != null && defaultRole != null && !defaultRole.isBlank()) {
                relationshipPort.grant(
                        dev.tsk.auth.core.authz.rebac.PrincipalRef.user(user.getId()),
                        dev.tsk.auth.core.authz.rebac.ResourceRef.global(),
                        defaultRole,
                        "post-registration-hook");
            }
        };
    }

    @Bean
    @ConditionalOnMissingBean(RegistrationService.class)
    public RegistrationService registrationService(UserStore userStore,
                                                    CredentialStore credentialStore,
                                                    IdAssigner ids,
                                                    UserType userType,
                                                    dev.tsk.auth.core.port.PostRegistrationHook postRegistrationHook,
                                                    AuthEventPublisher eventPublisher,
                                                    @org.springframework.beans.factory.annotation.Value(
                                                            "${tsk.auth.registration.allow-reserved-email-domains:false}")
                                                    boolean allowReservedEmailDomains,
                                                    dev.tsk.auth.autoconfigure.user.UserFieldBinder userFieldBinder,
                                                    org.springframework.security.crypto.password.PasswordEncoder passwordEncoder,
                                                    org.springframework.beans.factory.ObjectProvider<dev.tsk.auth.core.password.PasswordPolicy> passwordPolicy) {
        RegistrationService service = new RegistrationService(userStore, credentialStore, ids, userType,
                postRegistrationHook, eventPublisher,
                new dev.tsk.auth.autoconfigure.registration.EmailDomainPolicy(allowReservedEmailDomains), passwordEncoder);
        service.setUserFieldBinder(userFieldBinder);
        passwordPolicy.ifAvailable(service::setPasswordPolicy);
        return service;
    }

    /**
     * Reads the application's own user fields from its user class and moves them between JSON and the class: sign-up,
     * the profile and {@code PATCH /accounts/{id}}. {@code @Sensitive} fields are never read or written.
     * See {@code tsk.auth.user.*}.
     */
    @Bean
    @ConditionalOnMissingBean(dev.tsk.auth.autoconfigure.user.UserFieldBinder.class)
    public dev.tsk.auth.autoconfigure.user.UserFieldBinder tskUserFieldBinder(
            UserType userType, AuthProperties props,
            org.springframework.beans.factory.ObjectProvider<com.fasterxml.jackson.databind.ObjectMapper> objectMapper,
            org.springframework.beans.factory.ObjectProvider<jakarta.validation.Validator> validator) {
        AuthProperties.User cfg = props.getUser();
        if (!cfg.isCustomFields()) {
            return dev.tsk.auth.autoconfigure.user.UserFieldBinder.disabled(
                    dev.tsk.auth.autoconfigure.user.UserFields.none(userType.type()));
        }
        dev.tsk.auth.autoconfigure.user.UserFields fields = dev.tsk.auth.autoconfigure.user.UserFields.of(
                userType.type(), cfg.getSensitiveFields(), cfg.getReadOnlyFields());
        return new dev.tsk.auth.autoconfigure.user.UserFieldBinder(fields,
                objectMapper.getIfAvailable(() -> new com.fasterxml.jackson.databind.ObjectMapper().findAndRegisterModules()),
                validator.getIfAvailable(),
                cfg.getUnknownFields() == AuthProperties.User.UnknownFields.REJECT);
    }

    // Each controller below is registered as its API interface's default and backs off when the app provides
    // any bean implementing that interface (see TskAuthApi).

    @Bean
    @ConditionalOnMissingBean(RegistrationApi.class)
    public TskRegistrationController tskRegistrationController(RegistrationService registrationService,
                                                                   dev.tsk.auth.core.port.RateLimiter rateLimiter,
                                                                   ClientIpExtractor ipExtractor, AuthProperties props,
                                                                   AuthEventPublisher eventPublisher) {
        TskRegistrationController controller = new TskRegistrationController(registrationService);
        controller.setEventPublisher(eventPublisher);
        controller.setRateLimit(rateLimiter, ipExtractor, props.getRegistration().getMaxPerIp(), props.getRegistration().getWindow());
        return controller;
    }

    @Bean
    @ConditionalOnMissingBean(UsernameApi.class)
    public TskUsernameController tskUsernameController(UserStore userStore, dev.tsk.auth.core.port.RateLimiter rateLimiter,
                                                           ClientIpExtractor ipExtractor, AuthProperties props) {
        AuthProperties.RateLimit.UsernameCheck limit = props.getRateLimit().getUsernameCheck();
        return new TskUsernameController(userStore, rateLimiter, ipExtractor, limit.getRequests(), limit.getWindow());
    }

    /** {@code GET /providers}: the sign-in methods a login page can offer right now. */
    @Bean
    @ConditionalOnMissingBean(ProvidersApi.class)
    public TskProvidersController tskProvidersController(
            org.springframework.beans.factory.ObjectProvider<dev.tsk.auth.core.port.ProviderCatalog> catalog,
            AuthProperties props, dev.tsk.auth.core.port.RateLimiter rateLimiter, ClientIpExtractor ipExtractor,
            org.springframework.beans.factory.ObjectProvider<dev.tsk.auth.core.mfa.FactorService> factorService) {
        AuthProperties.RateLimit.ProviderList limit = props.getRateLimit().getProviders();
        TskProvidersController controller = new TskProvidersController(catalog.getIfAvailable(),
                props.getProviders().getCredential().isEnabled(), rateLimiter, ipExtractor, limit.getRequests(), limit.getWindow());
        controller.setFactorService(factorService::getIfAvailable);
        return controller;
    }

    // ── Account (profile, password, PIN, credentials) ─────────────────────────

    @Bean
    @ConditionalOnMissingBean(AccountApi.class)
    public TskAccountController tskAccountController(UserStore userStore, CredentialStore credentialStore,
                                            dev.tsk.auth.autoconfigure.authz.AuthorizationResolver authz,
                                            AuthEventPublisher eventPublisher, ClientIpExtractor ipExtractor,
                                            dev.tsk.auth.core.util.AuthCookies cookies,
                                            dev.tsk.auth.core.account.SignInMethods signInMethods,
                                            dev.tsk.auth.autoconfigure.user.UserFieldBinder userFieldBinder,
                                            SessionStore sessionStore, AttemptTracker attemptTracker,
                                            dev.tsk.auth.autoconfigure.security.TokenCutoffPolicy tokenCutoff,
                                            org.springframework.beans.factory.ObjectProvider<dev.tsk.auth.core.mfa.FactorService> factorService,
                                            org.springframework.security.crypto.password.PasswordEncoder passwordEncoder) {
        TskAccountController controller = new TskAccountController(userStore, credentialStore, authz, cookies,
                signInMethods, eventPublisher, ipExtractor, passwordEncoder);
        controller.setUserFieldBinder(userFieldBinder);
        controller.setSessionStore(sessionStore);
        controller.setAttemptTracker(attemptTracker);
        controller.setTokenCutoffPolicy(tokenCutoff);
        controller.setFactorService(factorService::getIfAvailable);
        return controller;
    }
}
