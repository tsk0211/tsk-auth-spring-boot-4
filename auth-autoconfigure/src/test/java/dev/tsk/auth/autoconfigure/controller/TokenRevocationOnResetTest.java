package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.autoconfigure.security.TokenCutoffPolicy;
import dev.tsk.auth.core.model.UserCredential;
import dev.tsk.auth.core.port.AttemptTracker;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthNotificationPort;
import dev.tsk.auth.core.port.CredentialStore;
import dev.tsk.auth.core.port.SessionStore;
import dev.tsk.auth.core.port.TokenCutoffStore;
import dev.tsk.auth.core.port.UserStore;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.http.ResponseEntity;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** A password reset must end the sessions AND void access tokens already issued under the old password. */
class TokenRevocationOnResetTest {

    private final CredentialStore credentials = mock(CredentialStore.class);
    private final SessionStore sessions = mock(SessionStore.class);
    private final TokenCutoffStore cutoffs = mock(TokenCutoffStore.class);
    private TskRecoveriesController controller;
    private UserCredential cred;

    @SuppressWarnings("unchecked")
    @BeforeEach
    void setUp() throws Exception {
        controller = new TskRecoveriesController(mock(UserStore.class), credentials, sessions, mock(AttemptTracker.class),
                mock(AuthEventPublisher.class), mock(ObjectProvider.class), "https://app.example.com", 15);
        controller.setTokenCutoffPolicy(new TokenCutoffPolicy(cutoffs, Clock.systemUTC()));
        cred = new UserCredential("u1");
        cred.setResetTokenHash(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest("raw-token".getBytes(StandardCharsets.UTF_8))));
        cred.setResetTokenExpiresAt(Instant.now().plusSeconds(600));
        when(credentials.findByResetTokenHash(cred.getResetTokenHash())).thenReturn(Optional.of(cred));
        when(credentials.save(any(UserCredential.class))).thenAnswer(i -> i.getArgument(0));
        when(credentials.consumeResetToken(eq(cred.getResetTokenHash()), any(Instant.class))).thenReturn(true);
    }

    @Test
    void aSuccessfulResetEndsSessionsAndVoidsLiveAccessTokens() {
        ResponseEntity<?> resp = controller.confirm(new RecoveriesApi.ConfirmRecoveryRequest("raw-token", "a-new-password-1"));
        assertThat(resp.getStatusCode().is2xxSuccessful()).isTrue();
        verify(sessions).revokeAllByUserId("u1");
        verify(cutoffs).setCutoff(eq("u1"), any(Instant.class));
    }

    @Test
    void aRefusedResetRevokesNothing() {
        controller.confirm(new RecoveriesApi.ConfirmRecoveryRequest("wrong-token", "a-new-password-1"));
        verify(sessions, never()).revokeAllByUserId(any());
        verify(cutoffs, never()).setCutoff(any(), any());
    }
}
