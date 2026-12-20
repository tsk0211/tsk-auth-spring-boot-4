package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.core.lock.AccountLock;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.UserCredential;
import dev.tsk.auth.core.port.AttemptTracker;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthNotificationPort;
import dev.tsk.auth.core.port.CredentialStore;
import dev.tsk.auth.core.port.SessionStore;
import dev.tsk.auth.core.port.UserStore;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;

import java.time.Instant;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** A completed password reset proves the owner through the emailed link, so it also lifts a full account lock. */
class ResetUnlocksLockedAccountTest {

    private final UserStore users = mock(UserStore.class);
    private final CredentialStore credentials = mock(CredentialStore.class);
    private final AuthNotificationPort notifier = mock(AuthNotificationPort.class);
    private final AccountLock lock = mock(AccountLock.class);
    private TskRecoveriesController controller;
    private String tokenHash;

    @SuppressWarnings("unchecked")
    @BeforeEach
    void setUp() {
        controller = new TskRecoveriesController(users, credentials, mock(SessionStore.class), mock(AttemptTracker.class),
                mock(AuthEventPublisher.class), mock(ObjectProvider.class), "https://app.example.com", 15);
        tokenHash = RecoveryLinkIssuer.sha256Hex("raw-token");
        UserCredential cred = new UserCredential("u1");
        cred.setResetTokenHash(tokenHash);
        cred.setResetTokenExpiresAt(Instant.now().plusSeconds(600));
        when(credentials.findByResetTokenHash(tokenHash)).thenReturn(Optional.of(cred));
        when(credentials.save(any(UserCredential.class))).thenAnswer(i -> i.getArgument(0));
        when(credentials.consumeResetToken(eq(tokenHash), any(Instant.class))).thenReturn(true);
    }

    @Test
    void aCompletedResetUnlocksTheAccount() {
        controller.setAccountLock(lock);
        controller.confirm(new RecoveriesApi.ConfirmRecoveryRequest("raw-token", "a-new-password-1"));
        verify(lock).unlock("u1");
    }

    @Test
    void aRefusedResetUnlocksNothing() {
        controller.setAccountLock(lock);
        controller.confirm(new RecoveriesApi.ConfirmRecoveryRequest("wrong-token", "a-new-password-1"));
        verify(lock, never()).unlock(anyString());
    }

    @Test
    void withoutAnAccountLockTheResetStillWorks() {
        assertThat(controller.confirm(new RecoveriesApi.ConfirmRecoveryRequest("raw-token", "a-new-password-1"))
                .getStatusCode().is2xxSuccessful()).isTrue();
    }

    @Test
    void aLockedAccountCanStillGetAResetLink() {
        issueFor(user(AccountLock.LOCKED_STATUS, false));
        verify(notifier).sendPasswordResetLink(eq("a@x.com"), anyString());
    }

    @Test
    void aDeletedOrSuspendedAccountGetsNoResetLink() {
        issueFor(user(AccountLock.LOCKED_STATUS, true));
        issueFor(user("SUSPENDED", false));
        verify(notifier, never()).sendPasswordResetLink(anyString(), anyString());
    }

    private void issueFor(BaseUser user) {
        when(users.findByEmail("a@x.com")).thenReturn(Optional.of(user));
        new RecoveryLinkIssuer(users, credentials, mock(AuthEventPublisher.class), notifier, "https://app.example.com", 15)
                .issueFor("a@x.com");
    }

    private static BaseUser user(String status, boolean deleted) {
        BaseUser u = new BaseUser();
        u.setId("u1");
        u.setEmail("a@x.com");
        u.setStatus(status);
        u.setDeleted(deleted);
        return u;
    }
}
