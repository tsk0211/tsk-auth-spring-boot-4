package dev.tsk.auth.autoconfigure.security.lock;

import dev.tsk.auth.core.lock.AccountLock;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.core.port.RateLimiter;
import dev.tsk.auth.core.port.SessionStore;
import dev.tsk.auth.core.port.UserStore;

import java.util.Objects;
import java.util.Optional;

/**
 * Keeps the lock in the user's own status ({@value AccountLock#LOCKED_STATUS}), so it lasts across restarts on every
 * store and every check that refuses an inactive user (sign-in, token refresh, passkeys, social login) refuses a
 * locked one too. Only an active account is locked: a suspended or deleted one keeps its status.
 */
public class TskAccountLock implements AccountLock {

    private static final String ACTIVE = "ACTIVE";

    private final UserStore userStore;
    private final SessionStore sessionStore;
    private final RateLimiter failures;
    private final AuthEventPublisher events;

    public TskAccountLock(UserStore userStore, SessionStore sessionStore, RateLimiter failures, AuthEventPublisher events) {
        this.userStore = Objects.requireNonNull(userStore, "userStore");
        this.sessionStore = Objects.requireNonNull(sessionStore, "sessionStore");
        this.failures = Objects.requireNonNull(failures, "failures");
        this.events = Objects.requireNonNull(events, "events");
    }

    @Override
    public boolean isLocked(String userId) {
        return find(userId).map(TskAccountLock::locked).orElse(false);
    }

    @Override
    public boolean lock(String userId) {
        Optional<BaseUser> found = find(userId);
        if (found.isEmpty() || !found.get().isActive()) return false;
        BaseUser user = found.get();
        user.setStatus(LOCKED_STATUS);
        userStore.save(user);
        sessionStore.revokeAllByUserId(userId);
        events.publish(AuthEvent.of(EventType.ACCOUNT_LOCKED, userId, null, null, null, false));
        return true;
    }

    @Override
    public boolean unlock(String userId) {
        Optional<BaseUser> found = find(userId).filter(TskAccountLock::locked);
        if (found.isEmpty()) return false;
        BaseUser user = found.get();
        user.setStatus(ACTIVE);
        userStore.save(user);
        failures.reset(AccountLock.failureKey(userId));
        events.publish(AuthEvent.of(EventType.ACCOUNT_UNLOCKED, userId, null, null, null, true));
        return true;
    }

    private Optional<BaseUser> find(String userId) {
        return userId == null ? Optional.empty() : userStore.findById(userId);
    }

    private static boolean locked(BaseUser user) {
        return !user.isDeleted() && LOCKED_STATUS.equalsIgnoreCase(user.getStatus());
    }
}
