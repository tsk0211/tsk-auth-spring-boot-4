package dev.tsk.auth.autoconfigure;

import dev.tsk.auth.autoconfigure.controller.AccountEmailApi;
import dev.tsk.auth.autoconfigure.controller.TskAccountEmailController;
import dev.tsk.auth.autoconfigure.controller.TskRecoveriesController;
import dev.tsk.auth.autoconfigure.controller.TskVerificationsController;
import dev.tsk.auth.autoconfigure.controller.RecoveriesApi;
import dev.tsk.auth.autoconfigure.controller.VerificationsApi;
import dev.tsk.auth.autoconfigure.security.ClientIpExtractor;
import dev.tsk.auth.core.port.*;
import dev.tsk.auth.core.port.AuthNotificationPort;
import dev.tsk.auth.core.port.CredentialStore;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/** Part of {@link AuthAutoConfiguration}: Email verification, email change and password recovery endpoints. */
@Configuration(proxyBeanMethods = false)
class AuthEmailAndRecoveryConfiguration {

    // ── Forgot password ───────────────────────────────────────────────────────
    // Provides POST /recoveries, POST /recoveries/validations and POST /recoveries/confirmations.
    //
    // ── Email verification endpoints and email change ─────────────────────────
    // The verification endpoints answer 503 unless an EmailVerificationPort bean exists (auth-mailer provides one).

    @Bean
    @ConditionalOnMissingBean(VerificationsApi.class)
    public TskVerificationsController tskVerificationsController(
            org.springframework.beans.factory.ObjectProvider<dev.tsk.auth.core.port.EmailVerificationPort> port,
            ClientIpExtractor ipExtractor) {
        return new TskVerificationsController(port, ipExtractor);
    }

    /** The reserved-domain rule registration uses, shared with email change. */
    @Bean
    @ConditionalOnMissingBean(dev.tsk.auth.autoconfigure.registration.EmailDomainPolicy.class)
    public dev.tsk.auth.autoconfigure.registration.EmailDomainPolicy tskAuthEmailDomainPolicy(
            @org.springframework.beans.factory.annotation.Value("${tsk.auth.registration.allow-reserved-email-domains:false}")
            boolean allowReservedEmailDomains) {
        return new dev.tsk.auth.autoconfigure.registration.EmailDomainPolicy(allowReservedEmailDomains);
    }

    @Bean
    @ConditionalOnMissingBean(AccountEmailApi.class)
    public TskAccountEmailController tskAccountEmailController(
            UserStore userStore, CredentialStore credentialStore, SessionStore sessionStore,
            dev.tsk.auth.autoconfigure.security.TokenCutoffPolicy tokenCutoff, AttemptTracker attemptTracker,
            AuthEventPublisher eventPublisher, ClientIpExtractor ipExtractor,
            dev.tsk.auth.autoconfigure.registration.EmailDomainPolicy domainPolicy,
            org.springframework.beans.factory.ObjectProvider<dev.tsk.auth.core.port.EmailVerificationPort> verification,
            org.springframework.beans.factory.ObjectProvider<dev.tsk.auth.core.port.AuthEmailNotificationPort> notifier,
            org.springframework.security.crypto.password.PasswordEncoder passwordEncoder) {
        return new TskAccountEmailController(userStore, credentialStore, sessionStore,
                tokenCutoff, attemptTracker, eventPublisher, ipExtractor, domainPolicy, verification, notifier,
                passwordEncoder);
    }

    // AuthNotificationPort is optional — if no implementation bean exists, the
    // controller still starts but returns HTTP 503 when called (clear error message).
    // This avoids a hard startup failure when the app doesn't need email delivery.

    @Bean
    @ConditionalOnMissingBean(RecoveriesApi.class)
    public TskRecoveriesController tskRecoveriesController(
            UserStore userStore,
            CredentialStore credentialStore,
            SessionStore sessionStore,
            AttemptTracker attemptTracker,
            AuthEventPublisher eventPublisher,
            org.springframework.beans.factory.ObjectProvider<AuthNotificationPort> notificationPortProvider,
            AuthProperties props,
            dev.tsk.auth.autoconfigure.security.TokenCutoffPolicy tokenCutoff,
            org.springframework.security.crypto.password.PasswordEncoder passwordEncoder,
            dev.tsk.auth.core.port.RateLimiter rateLimiter,
            org.springframework.beans.factory.ObjectProvider<dev.tsk.auth.core.lock.AccountLock> accountLock) {
        AuthProperties.ForgotPassword cfg = props.getForgotPassword();
        TskRecoveriesController controller = new TskRecoveriesController(
                userStore,
                credentialStore,
                sessionStore,
                attemptTracker,
                eventPublisher,
                notificationPortProvider,   // null = no email configured
                cfg.getResetUrlBase(),
                cfg.getTokenExpiryMinutes(),
                passwordEncoder
        );
        controller.setTokenCutoffPolicy(tokenCutoff);
        controller.setAccountLock(accountLock.getIfAvailable());
        controller.setRequestLimit(dev.tsk.auth.autoconfigure.controller.RecoveryRequestLimit.of(
                rateLimiter, cfg.getRequestLimit(), cfg.getRequestWindow()));
        controller.setExecutor(TskRecoveriesController.backgroundExecutor());
        return controller;
    }
}
