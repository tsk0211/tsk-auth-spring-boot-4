package dev.tsk.auth.autoconfigure.security.lock;

import dev.tsk.auth.autoconfigure.security.InMemoryRateLimiter;
import dev.tsk.auth.core.lock.AccountLock;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.core.port.SessionStore;
import dev.tsk.auth.core.port.UserStore;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.time.Duration;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class TskAccountLockTest {

    private final UserStore users = mock(UserStore.class);
    private final SessionStore sessions = mock(SessionStore.class);
    private final AuthEventPublisher events = mock(AuthEventPublisher.class);
    private final InMemoryRateLimiter limiter = new InMemoryRateLimiter();
    private final TskAccountLock lock = new TskAccountLock(users, sessions, limiter, events);
    private BaseUser user;

    @BeforeEach
    void setUp() {
        user = new BaseUser();
        user.setId("u1");
        user.setStatus("ACTIVE");
        when(users.findById("u1")).thenReturn(Optional.of(user));
    }

    @Test
    void lockingAnActiveAccountMarksItEndsItsSessionsAndSaysSo() {
        assertThat(lock.lock("u1")).isTrue();

        assertThat(user.getStatus()).isEqualTo(AccountLock.LOCKED_STATUS);
        assertThat(user.isActive()).isFalse();
        assertThat(lock.isLocked("u1")).isTrue();
        verify(users).save(user);
        verify(sessions).revokeAllByUserId("u1");
        ArgumentCaptor<AuthEvent> event = ArgumentCaptor.forClass(AuthEvent.class);
        verify(events).publish(event.capture());
        assertThat(event.getValue().type()).isEqualTo(EventType.ACCOUNT_LOCKED);
    }

    @Test
    void lockingTwiceOnlyLocksOnce() {
        lock.lock("u1");
        assertThat(lock.lock("u1")).isFalse();
    }

    @Test
    void aSuspendedDeletedOrUnknownAccountIsNotLocked() {
        user.setStatus("SUSPENDED");
        assertThat(lock.lock("u1")).isFalse();
        assertThat(user.getStatus()).isEqualTo("SUSPENDED");

        assertThat(lock.lock("nobody")).isFalse();
        assertThat(lock.lock(null)).isFalse();
        assertThat(lock.isLocked(null)).isFalse();
        verify(sessions, never()).revokeAllByUserId(anyString());
    }

    @Test
    void aDeletedAccountDoesNotCountAsLocked() {
        user.setStatus(AccountLock.LOCKED_STATUS);
        user.setDeleted(true);
        assertThat(lock.isLocked("u1")).isFalse();
        assertThat(lock.unlock("u1")).isFalse();
    }

    @Test
    void unlockingRestoresTheAccountAndClearsItsFailureCount() {
        for (int i = 0; i < 10; i++) limiter.tryAcquire(AccountLock.failureKey("u1"), 10, Duration.ofHours(1));
        lock.lock("u1");

        assertThat(lock.unlock("u1")).isTrue();

        assertThat(user.getStatus()).isEqualTo("ACTIVE");
        assertThat(limiter.peek(AccountLock.failureKey("u1"), 10, Duration.ofHours(1)).allowed()).isTrue();
    }

    @Test
    void unlockingAnAccountThatIsNotLockedChangesNothing() {
        assertThat(lock.unlock("u1")).isFalse();
        assertThat(lock.unlock("nobody")).isFalse();
        verify(users, never()).save(any());
    }
}
