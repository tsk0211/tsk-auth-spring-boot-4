package dev.tsk.auth.autoconfigure.orchestrator;

import dev.tsk.auth.autoconfigure.AuthProperties;
import dev.tsk.auth.autoconfigure.security.InMemoryAttemptTracker;
import dev.tsk.auth.autoconfigure.security.InMemoryRateLimiter;
import dev.tsk.auth.core.lock.AccountLock;
import dev.tsk.auth.core.lock.AccountUnlock;
import dev.tsk.auth.core.model.AuthSessionModel;
import dev.tsk.auth.core.port.SessionStore;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The per-account limit. Without a lock (soft mode), the tenth failure on one account, from any address, keeps new
 * devices out; with one, it locks the account on every device and asks for an unlock code to be sent.
 */
class AccountLockTest {

    private final SessionStore sessions = mock(SessionStore.class);

    private LoginGuard guard() {
        AuthProperties.Session cfg = new AuthProperties().getSession();
        LoginGuard guard = new LoginGuard(new InMemoryAttemptTracker(cfg.getLockoutMaxAttempts(), cfg.getLockoutDuration()), sessions);
        guard.setAccountThrottle(new InMemoryRateLimiter(), cfg.getAccountMaxFailures(), cfg.getAccountFailureWindow());
        return guard;
    }

    @Test
    void theTenthFailureLocksTheAccountButTheNinthDoesNot() {
        when(sessions.findAllByUserId("u1")).thenReturn(List.of());
        LoginGuard guard = guard();

        for (int i = 0; i < 9; i++) guard.recordFailure(LoginGuard.attemptKey("10.0.0." + i, "u1"), "u1");
        assertThat(guard.accountThrottled("u1", "10.9.9.9")).isFalse();

        guard.recordFailure(LoginGuard.attemptKey("10.0.0.9", "u1"), "u1");

        assertThat(guard.accountThrottled("u1", "10.9.9.9")).isTrue();
        assertThat(guard.accountThrottled("u2", "10.9.9.9")).isFalse();
    }

    @Test
    void theFifthFailureFromOneAddressTimesThatAddressOut() {
        LoginGuard guard = guard();
        String key = LoginGuard.attemptKey("10.0.0.1", "u1");

        for (int i = 0; i < 4; i++) guard.recordFailure(key, "u1");
        assertThat(guard.isLocked(key)).isFalse();
        guard.recordFailure(key, "u1");

        assertThat(guard.isLocked(key)).isTrue();
        assertThat(guard.isLocked(LoginGuard.attemptKey("10.0.0.2", "u1"))).isFalse();
    }

    @Test
    void aDeviceTheUserIsSignedInOnCanStillTryWhileTheAccountIsLocked() {
        AuthSessionModel known = mock(AuthSessionModel.class);
        when(known.getIpAddress()).thenReturn("192.168.1.5");
        when(sessions.findAllByUserId("u1")).thenReturn(List.of(known));
        LoginGuard guard = guard();

        for (int i = 0; i < 10; i++) guard.recordFailure(LoginGuard.attemptKey("10.0.0." + i, "u1"), "u1");

        assertThat(guard.accountThrottled("u1", "192.168.1.5")).isFalse();
        assertThat(guard.accountThrottled("u1", "10.9.9.9")).isTrue();
    }

    @Test
    void zeroSwitchesTheAccountLimitOff() {
        LoginGuard guard = new LoginGuard(new InMemoryAttemptTracker(5, Duration.ofMinutes(1)), sessions);
        guard.setAccountThrottle(new InMemoryRateLimiter(), 0, Duration.ofHours(1));
        for (int i = 0; i < 20; i++) guard.recordFailure("k" + i, "u1");
        assertThat(guard.accountThrottled("u1", "1.2.3.4")).isFalse();
    }

    // ── full lock ─────────────────────────────────────────────────────────────

    private final AccountLock lock = mock(AccountLock.class);
    private final AccountUnlock unlock = mock(AccountUnlock.class);

    private LoginGuard lockingGuard() {
        LoginGuard guard = guard();
        guard.setAccountLock(lock, unlock);
        return guard;
    }

    @Test
    void withTheFullLockTheNinthFailureLocksNothingAndTheTenthLocksAndSendsACode() {
        when(lock.lock("u1")).thenReturn(true);
        LoginGuard guard = lockingGuard();

        for (int i = 0; i < 9; i++) guard.recordFailure(LoginGuard.attemptKey("10.0.0." + i, "u1"), "u1");
        verify(lock, never()).lock(anyString());

        guard.recordFailure(LoginGuard.attemptKey("10.0.0.9", "u1"), "u1");

        verify(lock).lock("u1");
        verify(unlock).sendCodeToUser("u1");
    }

    @Test
    void withTheFullLockEvenAKnownDeviceIsRefused() {
        AuthSessionModel known = mock(AuthSessionModel.class);
        when(known.getIpAddress()).thenReturn("192.168.1.5");
        when(sessions.findAllByUserId("u1")).thenReturn(List.of(known));
        when(lock.isLocked("u1")).thenReturn(true);
        LoginGuard guard = lockingGuard();

        assertThat(guard.accountLocked("u1")).isTrue();
        assertThat(guard.accountLocked(null)).isFalse();
        assertThat(guard.accountThrottled("u1", "10.9.9.9")).isFalse();   // the lock speaks instead of the backoff
    }

    @Test
    void anAccountThatCannotBeLockedSendsNoCode() {
        when(lock.lock("u1")).thenReturn(false);   // already locked, or suspended
        LoginGuard guard = lockingGuard();
        for (int i = 0; i < 12; i++) guard.recordFailure(LoginGuard.attemptKey("10.0.0." + i, "u1"), "u1");
        verify(unlock, never()).sendCodeToUser(anyString());
    }

    @Test
    void aLockWithoutAnUnlockStillLocks() {
        when(lock.lock("u1")).thenReturn(true);
        LoginGuard guard = guard();
        guard.setAccountLock(lock, null);
        for (int i = 0; i < 10; i++) guard.recordFailure(LoginGuard.attemptKey("10.0.0." + i, "u1"), "u1");
        verify(lock).lock("u1");
    }

    @Test
    void withoutTheLockNothingIsReportedLocked() {
        assertThat(guard().accountLocked("u1")).isFalse();
    }
}
