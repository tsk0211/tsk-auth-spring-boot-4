package dev.tsk.auth.autoconfigure.orchestrator;

import dev.tsk.auth.core.lock.AccountLock;
import dev.tsk.auth.core.lock.AccountUnlock;
import dev.tsk.auth.core.port.AttemptTracker;
import dev.tsk.auth.core.port.RateLimiter;
import dev.tsk.auth.core.port.SessionStore;

import java.time.Duration;

/**
 * Failure counting for logins: the per-address lockout ({@link AttemptTracker}) and the per-account limit (see
 * AuthProperties.Session#accountMaxFailures). With an {@link AccountLock}, reaching the account limit locks the account
 * on every device until its owner enters an emailed code; without one, it only keeps new devices out for a while.
 */
final class LoginGuard {

    private final AttemptTracker attemptTracker;
    private final SessionStore sessionStore;

    // Per-account failure backoff. Null limiter = off.
    private RateLimiter accountLimiter;
    private int accountMaxFailures;
    private Duration accountFailureWindow = Duration.ofHours(1);
    // Full lock: null = the soft backoff only.
    private AccountLock accountLock;
    private AccountUnlock accountUnlock;

    LoginGuard(AttemptTracker attemptTracker, SessionStore sessionStore) {
        this.attemptTracker = attemptTracker;
        this.sessionStore = sessionStore;
    }

    void setAccountThrottle(RateLimiter limiter, int maxFailures, Duration window) {
        this.accountLimiter = maxFailures > 0 ? limiter : null;
        this.accountMaxFailures = maxFailures;
        if (window != null) this.accountFailureWindow = window;
    }

    /** Turns the account limit into a full lock. Both null = the soft backoff only. */
    void setAccountLock(AccountLock lock, AccountUnlock unlock) {
        this.accountLock = lock;
        this.accountUnlock = unlock;
    }

    static String attemptKey(String ipAddress, String userId) {
        return (ipAddress != null ? ipAddress : "unknown") + ":" + userId;
    }

    boolean isLocked(String attemptKey) {
        return attemptTracker.isLocked(attemptKey);
    }

    /** Counts a failed check against the address and, when there is one, the account. */
    void recordFailure(String attemptKey, String userId) {
        attemptTracker.recordFailure(attemptKey);
        countAccountFailure(userId);
    }

    void recordSuccess(String attemptKey) {
        attemptTracker.recordSuccess(attemptKey);
    }

    private static String accountKey(String userId) { return AccountLock.failureKey(userId); }

    private void countAccountFailure(String userId) {
        if (accountLimiter == null || userId == null) return;
        accountLimiter.tryAcquire(accountKey(userId), accountMaxFailures, accountFailureWindow);
        if (accountLock != null && overAccountLimit(userId) && accountLock.lock(userId) && accountUnlock != null) {
            accountUnlock.sendCodeToUser(userId);
        }
    }

    private boolean overAccountLimit(String userId) {
        return !accountLimiter.peek(accountKey(userId), accountMaxFailures, accountFailureWindow).allowed();
    }

    /** True when the account carries the full lock (every device is refused until the emailed code is entered). */
    boolean accountLocked(String userId) {
        return accountLock != null && userId != null && accountLock.isLocked(userId);
    }

    /**
     * True when the account is over its failure budget and {@code ipAddress} is not a device the user is already signed in
     * on. The per-address lockout cannot see an attack that comes from many addresses; this can, and the exception keeps
     * the real user (on a known device) able to get in while it lasts. Always false with the full lock, which
     * {@link #accountLocked} reports instead.
     */
    boolean accountThrottled(String userId, String ipAddress) {
        if (accountLimiter == null || userId == null || accountLock != null) return false;
        if (accountLimiter.peek(accountKey(userId), accountMaxFailures, accountFailureWindow).allowed()) return false;
        if (ipAddress == null) return true;
        return sessionStore.findAllByUserId(userId).stream().noneMatch(s -> ipAddress.equals(s.getIpAddress()));
    }
}
