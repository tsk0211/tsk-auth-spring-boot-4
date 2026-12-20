package dev.tsk.auth.autoconfigure;

import dev.tsk.auth.autoconfigure.controller.TskSessionsController;
import dev.tsk.auth.autoconfigure.controller.SessionsApi;
import dev.tsk.auth.autoconfigure.orchestrator.AuthOrchestrator;
import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.autoconfigure.security.AuthenticationExceptionAdvice;
import dev.tsk.auth.autoconfigure.security.ClientIpExtractor;
import dev.tsk.auth.autoconfigure.security.JwtAuthFilter;
import dev.tsk.auth.core.port.IpGeolocationService;
import dev.tsk.auth.core.port.SubscriptionPort;
import dev.tsk.auth.core.model.SubscriptionInfo;
import dev.tsk.auth.core.port.*;
import dev.tsk.auth.core.provider.AuthProvider;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import java.util.List;
import org.springframework.context.annotation.Configuration;

/** Part of {@link AuthAutoConfiguration}: Login and sessions: the orchestrator, the sessions endpoint, the JWT filter and the checks it uses. */
@Configuration(proxyBeanMethods = false)
class AuthSessionsConfiguration {

    // ── Orchestrator + Controller ─────────────────────────────────────────────────

    @Bean
    @ConditionalOnMissingBean(SubscriptionPort.class)
    public SubscriptionPort noOpSubscriptionPort() {
        // Free tier always allowed — consuming apps override with their billing integration.
        return new SubscriptionPort() {
            @Override
            public SubscriptionInfo getForUser(String userId) {
                return SubscriptionInfo.freeTier(userId);
            }
            @Override
            public boolean canCreateSession(String userId, int currentSessionCount) {
                return true; // Free tier: no session limit
            }
        };
    }

    @Bean
    @ConditionalOnMissingBean(AuthOrchestrator.class)
    // Only one AuthStateStore ever exists: the Redis, JDBC and in-memory beans are each @ConditionalOnMissingBean.
    @SuppressWarnings("java:S9352")
    public AuthOrchestrator authOrchestrator(
            List<AuthProvider>    authProviders,
            AuthStateStore        authStateStore,
            SessionStore          sessionStore,
            TokenService          tokenService,
            CookieEncryptor       cookieEncryptor,
            UserStore             userStore,
            AuthEventPublisher    eventPublisher,
            AttemptTracker        attemptTracker,
            RefreshTokenReuseDetector reuseDetector,
            org.springframework.beans.factory.ObjectProvider<IpGeolocationService> geoProvider,
            SubscriptionPort      subscriptionPort,
            ObjectMapper          objectMapper,
            dev.tsk.auth.autoconfigure.authz.AuthorizationResolver authz,
            AuthProperties        props,
            org.springframework.beans.factory.ObjectProvider<dev.tsk.auth.core.notify.NewDeviceAlerts> newDeviceAlerts,
            dev.tsk.auth.core.port.RateLimiter rateLimiter,
            org.springframework.security.crypto.password.PasswordEncoder passwordEncoder,
            org.springframework.beans.factory.ObjectProvider<dev.tsk.auth.core.lock.AccountLock> accountLock,
            org.springframework.beans.factory.ObjectProvider<dev.tsk.auth.core.lock.AccountUnlock> accountUnlock) {
        AuthOrchestrator orchestrator = new AuthOrchestrator(
                authProviders, authStateStore,
                sessionStore, tokenService, cookieEncryptor, userStore,
                eventPublisher, attemptTracker,
                reuseDetector,
                geoProvider.getIfAvailable(),
                subscriptionPort,
                objectMapper,
                props.getSubscription().isEnabled(),
                props.getSubscription().isIncludeInJwt(),
                authz,
                props.getJwt().getRefreshExpiryShortMs(),
                props.getSession().getMaxConcurrent(),
                newDeviceAlerts.getIfAvailable(),
                passwordEncoder
        );
        orchestrator.setAccountThrottle(rateLimiter, props.getSession().getAccountMaxFailures(),
                props.getSession().getAccountFailureWindow(), accountLock.getIfAvailable(), accountUnlock.getIfAvailable());
        return orchestrator;
    }

    /**
     * "New sign-in from Windows — Chrome near Pune" alerts. On by default; switch off with
     * tsk.auth.notifications.new-device-alerts=false. Shared with the social-login success handler.
     */
    @Bean
    @ConditionalOnMissingBean(dev.tsk.auth.core.notify.NewDeviceAlerts.class)
    @org.springframework.boot.autoconfigure.condition.ConditionalOnProperty(
            prefix = "tsk.auth.notifications", name = "new-device-alerts", havingValue = "true", matchIfMissing = true)
    public dev.tsk.auth.core.notify.NewDeviceAlerts newDeviceAlerts(
            AuthEventPublisher eventPublisher,
            org.springframework.beans.factory.ObjectProvider<IpGeolocationService> geoProvider) {
        return new dev.tsk.auth.core.notify.NewDeviceAlerts(eventPublisher, geoProvider.getIfAvailable());
    }

    // ── Authorization resolver (GLOBAL-scope RBAC+ReBAC, for JWT claims) ──────

    @Bean
    @ConditionalOnMissingBean(dev.tsk.auth.autoconfigure.authz.AuthorizationResolver.class)
    public dev.tsk.auth.autoconfigure.authz.AuthorizationResolver authorizationResolver(
            dev.tsk.auth.core.authz.rebac.RelationshipPort relationshipPort,
            dev.tsk.auth.core.authz.rbac.RolePermissionPort rolePermissionPort) {
        return new dev.tsk.auth.autoconfigure.authz.AuthorizationResolver(relationshipPort, rolePermissionPort);
    }

    @Bean
    @ConditionalOnMissingBean(SessionsApi.class)
    public TskSessionsController tskSessionsController(AuthOrchestrator orchestrator,
                                         ClientIpExtractor ipExtractor, dev.tsk.auth.core.util.AuthCookies cookies,
                                         dev.tsk.auth.core.port.RateLimiter rateLimiter, AuthProperties props) {
        TskSessionsController controller = new TskSessionsController(orchestrator, ipExtractor, cookies);
        AuthProperties.RateLimit.LoginStart limit = props.getRateLimit().getLoginStart();
        controller.setLoginStartLimit(rateLimiter, limit.getRequests(), limit.getWindow());
        return controller;
    }

    // ── JWT Bearer filter ─────────────────────────────────────────────────────

    @Bean
    @ConditionalOnMissingBean(JwtAuthFilter.class)
    public JwtAuthFilter jwtAuthFilter(
            TokenService tokenService,
            @org.springframework.beans.factory.annotation.Qualifier("handlerExceptionResolver")
            org.springframework.web.servlet.HandlerExceptionResolver handlerExceptionResolver,
            AuthProperties props,
            dev.tsk.auth.autoconfigure.security.TokenCutoffPolicy tokenCutoffPolicy) {
        return new JwtAuthFilter(tokenService, handlerExceptionResolver,
                new dev.tsk.auth.autoconfigure.security.VerifiedEmailPolicy(
                        props.getSecurity().isRequireVerifiedEmail(),
                        props.getSecurity().getVerifiedEmailRequiredPaths(),
                        props.getSecurity().getVerifiedEmailExemptPaths(),
                        dev.tsk.auth.core.api.ApiPaths.of(props.getApi().getBasePath())),
                tokenCutoffPolicy);
    }

    /** Strict mode for API keys: the key owner's verified state decides, using the same paths as for JWTs. */
    @Bean
    @ConditionalOnMissingBean(dev.tsk.auth.core.port.VerifiedEmailGate.class)
    public dev.tsk.auth.core.port.VerifiedEmailGate tskAuthVerifiedEmailGate(UserStore userStore, AuthProperties props) {
        return new dev.tsk.auth.autoconfigure.security.UserVerifiedEmailGate(
                new dev.tsk.auth.autoconfigure.security.VerifiedEmailPolicy(
                        props.getSecurity().isRequireVerifiedEmail(),
                        props.getSecurity().getVerifiedEmailRequiredPaths(),
                        props.getSecurity().getVerifiedEmailExemptPaths(),
                        dev.tsk.auth.core.api.ApiPaths.of(props.getApi().getBasePath())),
                userStore, java.time.Clock.systemUTC());
    }

    /** Voids a user's live access tokens on demand (email change). A no-op when no TokenCutoffStore is available. */
    @Bean
    @ConditionalOnMissingBean(dev.tsk.auth.autoconfigure.security.TokenCutoffPolicy.class)
    public dev.tsk.auth.autoconfigure.security.TokenCutoffPolicy tskAuthTokenCutoffPolicy(
            org.springframework.beans.factory.ObjectProvider<dev.tsk.auth.core.port.TokenCutoffStore> store) {
        dev.tsk.auth.core.port.TokenCutoffStore s = store.getIfAvailable();
        return s == null ? dev.tsk.auth.autoconfigure.security.TokenCutoffPolicy.off()
                : new dev.tsk.auth.autoconfigure.security.TokenCutoffPolicy(s, java.time.Clock.systemUTC());
    }

    @Bean
    @ConditionalOnMissingBean(AuthenticationExceptionAdvice.class)
    public AuthenticationExceptionAdvice authenticationExceptionAdvice() {
        return new AuthenticationExceptionAdvice();
    }

    /** Structured 403/401 for authorization denials (code + required permission + request id). */
    @Bean
    @ConditionalOnMissingBean(dev.tsk.auth.autoconfigure.security.AuthorizationExceptionAdvice.class)
    public dev.tsk.auth.autoconfigure.security.AuthorizationExceptionAdvice authorizationExceptionAdvice(
            AuthEventPublisher eventPublisher, ClientIpExtractor ipExtractor) {
        dev.tsk.auth.autoconfigure.security.AuthorizationExceptionAdvice advice =
                new dev.tsk.auth.autoconfigure.security.AuthorizationExceptionAdvice();
        advice.setEventPublisher(eventPublisher);
        advice.setIpExtractor(ipExtractor);
        return advice;
    }
}
