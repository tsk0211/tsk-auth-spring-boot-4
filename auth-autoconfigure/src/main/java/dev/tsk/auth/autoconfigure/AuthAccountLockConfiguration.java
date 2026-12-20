package dev.tsk.auth.autoconfigure;

import dev.tsk.auth.autoconfigure.controller.AccountUnlockApi;
import dev.tsk.auth.autoconfigure.controller.TskAccountUnlockController;
import dev.tsk.auth.autoconfigure.security.lock.TskAccountLock;
import dev.tsk.auth.autoconfigure.security.lock.TskAccountUnlock;
import dev.tsk.auth.core.lock.AccountLock;
import dev.tsk.auth.core.lock.AccountUnlock;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthNotificationPort;
import dev.tsk.auth.core.port.AuthStateStore;
import dev.tsk.auth.core.port.RateLimiter;
import dev.tsk.auth.core.port.SessionStore;
import dev.tsk.auth.core.port.UserStore;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Part of {@link AuthAutoConfiguration}: the full account lock and its emailed unlock code. On by default; switch it
 * off with {@code tsk.auth.session.account-lock.enabled=false}. Each bean steps aside for one of your own.
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnProperty(prefix = "tsk.auth.session.account-lock", name = "enabled", havingValue = "true",
        matchIfMissing = true)
class AuthAccountLockConfiguration {

    @Bean
    @ConditionalOnMissingBean(AccountLock.class)
    public TskAccountLock tskAccountLock(UserStore userStore, SessionStore sessionStore, RateLimiter rateLimiter,
                                        AuthEventPublisher eventPublisher) {
        return new TskAccountLock(userStore, sessionStore, rateLimiter, eventPublisher);
    }

    @Bean
    @ConditionalOnMissingBean(AccountUnlock.class)
    @SuppressWarnings("java:S9352") // the AuthStateStore beans are mutually exclusive: exactly one exists at runtime
    public TskAccountUnlock tskAccountUnlock(UserStore userStore, AccountLock accountLock, AuthStateStore authStateStore,
                                            RateLimiter rateLimiter, ObjectProvider<AuthNotificationPort> notifier,
                                            AuthProperties props) {
        return new TskAccountUnlock(userStore, accountLock, authStateStore, rateLimiter, notifier.getIfAvailable(),
                props.getSession().getAccountLock());
    }

    @Bean
    @ConditionalOnMissingBean(AccountUnlockApi.class)
    public TskAccountUnlockController tskAccountUnlockController(AccountUnlock accountUnlock) {
        TskAccountUnlockController controller = new TskAccountUnlockController(accountUnlock);
        controller.setExecutor(TskAccountUnlockController.backgroundExecutor());
        return controller;
    }
}
