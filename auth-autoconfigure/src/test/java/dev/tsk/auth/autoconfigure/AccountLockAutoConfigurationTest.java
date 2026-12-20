package dev.tsk.auth.autoconfigure;

import dev.tsk.auth.autoconfigure.controller.AccountUnlockApi;
import dev.tsk.auth.autoconfigure.controller.TskAccountUnlockController;
import dev.tsk.auth.autoconfigure.security.InMemoryRateLimiter;
import dev.tsk.auth.autoconfigure.security.lock.TskAccountLock;
import dev.tsk.auth.autoconfigure.security.lock.TskAccountUnlock;
import dev.tsk.auth.core.lock.AccountLock;
import dev.tsk.auth.core.lock.AccountUnlock;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthStateStore;
import dev.tsk.auth.core.port.RateLimiter;
import dev.tsk.auth.core.port.SessionStore;
import dev.tsk.auth.core.port.UserStore;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

class AccountLockAutoConfigurationTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withUserConfiguration(AuthAccountLockConfiguration.class)
            .withBean(UserStore.class, () -> mock(UserStore.class))
            .withBean(SessionStore.class, () -> mock(SessionStore.class))
            .withBean(AuthStateStore.class, () -> mock(AuthStateStore.class))
            .withBean(AuthEventPublisher.class, () -> mock(AuthEventPublisher.class))
            .withBean(RateLimiter.class, InMemoryRateLimiter::new)
            .withBean(AuthProperties.class, AuthProperties::new);

    @Test
    void theFullLockIsOnByDefault() {
        runner.run(ctx -> {
            assertThat(ctx).hasSingleBean(AccountLock.class);
            assertThat(ctx.getBean(AccountLock.class)).isInstanceOf(TskAccountLock.class);
            assertThat(ctx.getBean(AccountUnlock.class)).isInstanceOf(TskAccountUnlock.class);
            assertThat(ctx.getBean(AccountUnlockApi.class)).isInstanceOf(TskAccountUnlockController.class);
        });
    }

    @Test
    void itCanBeSwitchedOff() {
        runner.withPropertyValues("tsk.auth.session.account-lock.enabled=false").run(ctx -> {
            assertThat(ctx).doesNotHaveBean(AccountLock.class);
            assertThat(ctx).doesNotHaveBean(AccountUnlock.class);
            assertThat(ctx).doesNotHaveBean(AccountUnlockApi.class);
        });
    }

    @Test
    void anApplicationCanReplaceEachPiece() {
        AccountLock ownLock = mock(AccountLock.class);
        AccountUnlock ownUnlock = mock(AccountUnlock.class);
        runner.withBean(AccountLock.class, () -> ownLock).withBean(AccountUnlock.class, () -> ownUnlock).run(ctx -> {
            assertThat(ctx.getBean(AccountLock.class)).isSameAs(ownLock);
            assertThat(ctx.getBean(AccountUnlock.class)).isSameAs(ownUnlock);
        });
    }

    @Test
    void settingsBindWithDefaults() {
        var settings = new AuthProperties().getSession().getAccountLock();
        assertThat(settings.isEnabled()).isTrue();
        assertThat(settings.getCodeTtl()).hasMinutes(15);
        assertThat(settings.getMaxCodeAttempts()).isEqualTo(5);
        assertThat(settings.getRequestLimit()).isEqualTo(5);
        assertThat(settings.getRequestWindow()).hasMinutes(15);
    }
}
