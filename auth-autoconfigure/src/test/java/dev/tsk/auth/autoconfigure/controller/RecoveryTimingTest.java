package dev.tsk.auth.autoconfigure.controller;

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
import org.springframework.http.ResponseEntity;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The answer to "send me a reset link" must not depend on whether the account exists, in time as well as in words: the
 * lookup, the token and the mail all happen after the answer has gone.
 */
class RecoveryTimingTest {

    private UserStore users;
    private CredentialStore credentials;
    private AuthNotificationPort mail;
    private AttemptTracker attempts;
    private TskRecoveriesController controller;
    private final List<Runnable> queued = new ArrayList<>();

    @SuppressWarnings("unchecked")
    @BeforeEach
    void setUp() {
        users = mock(UserStore.class);
        credentials = mock(CredentialStore.class);
        mail = mock(AuthNotificationPort.class);
        attempts = mock(AttemptTracker.class);
        ObjectProvider<AuthNotificationPort> provider = mock(ObjectProvider.class);
        when(provider.getIfAvailable(any())).thenReturn(mail);
        controller = new TskRecoveriesController(users, credentials, mock(SessionStore.class), attempts,
                mock(AuthEventPublisher.class), provider, "https://app.example.com", 15);
        controller.setExecutor(queued::add);                       // holds the work instead of running it

        BaseUser alice = new BaseUser();
        alice.setId("u1");
        alice.setEmail("alice@x.com");
        alice.setStatus("ACTIVE");
        when(users.findByEmail("alice@x.com")).thenReturn(Optional.of(alice));
        when(users.findByEmail("nobody@x.com")).thenReturn(Optional.empty());
        when(credentials.findByUserId("u1")).thenReturn(Optional.of(new UserCredential("u1")));
        when(credentials.save(any(UserCredential.class))).thenAnswer(i -> i.getArgument(0));
    }

    private ResponseEntity<?> start(String email) {
        return controller.start(new RecoveriesApi.StartRecoveryRequest(email));
    }

    @Test
    void nothingThatDiffersBetweenKnownAndUnknownHappensBeforeTheAnswer() {
        ResponseEntity<?> known = start("alice@x.com");
        ResponseEntity<?> unknown = start("nobody@x.com");

        assertThat(known.getStatusCode()).isEqualTo(unknown.getStatusCode());
        assertThat(String.valueOf(known.getBody())).isEqualTo(String.valueOf(unknown.getBody()));
        verify(users, never()).findByEmail(anyString());               // not even the lookup has run yet
        verify(mail, never()).sendPasswordResetLink(anyString(), anyString());
        verify(attempts, org.mockito.Mockito.times(2)).recordFailure(anyString());   // the limit is counted for both, in the request
        assertThat(queued).hasSize(2);
    }

    @Test
    void whenTheBackgroundWorkRunsAKnownAccountGetsItsLinkAndAnUnknownOneNothing() {
        start("alice@x.com");
        start("nobody@x.com");

        queued.forEach(Runnable::run);

        verify(mail).sendPasswordResetLink(org.mockito.ArgumentMatchers.eq("alice@x.com"), org.mockito.ArgumentMatchers.startsWith("https://app.example.com/auth/reset-password?token="));
        verify(mail, org.mockito.Mockito.times(1)).sendPasswordResetLink(anyString(), anyString());
    }

    @Test
    void aFailureInTheBackgroundWorkIsLoggedNotThrownAndTheNextRequestStillWorks() {
        when(users.findByEmail("alice@x.com")).thenThrow(new IllegalStateException("db down"));
        start("alice@x.com");

        queued.forEach(Runnable::run);                              // must not throw

        org.mockito.Mockito.doReturn(Optional.empty()).when(users).findByEmail("alice@x.com");
        assertThat(start("alice@x.com").getStatusCode().is2xxSuccessful()).isTrue();
    }
}
