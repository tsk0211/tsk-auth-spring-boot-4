package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.autoconfigure.authz.AuthorizationResolver;
import dev.tsk.auth.autoconfigure.security.TokenCutoffPolicy;
import dev.tsk.auth.autoconfigure.security.TskAuthDetails;
import dev.tsk.auth.core.mfa.FactorService;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.UserCredential;
import dev.tsk.auth.core.port.AttemptTracker;
import dev.tsk.auth.core.port.CredentialStore;
import dev.tsk.auth.core.port.SessionStore;
import dev.tsk.auth.core.port.UserStore;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * What a stolen access token (five minutes, and stealable) must not be enough for: deleting the account, setting the first
 * password, and changing the password without ending the other sessions.
 */
class AccountSensitiveActionsTest {

    private static final BCryptPasswordEncoder ENCODER = new BCryptPasswordEncoder(4);

    private UserStore users;
    private CredentialStore credentials;
    private SessionStore sessions;
    private FactorService factors;
    private AttemptTracker attempts;
    private TokenCutoffPolicy cutoff;
    private TskAccountController controller;
    private BaseUser alice;
    private UserCredential credential;
    private UsernamePasswordAuthenticationToken caller;

    @BeforeEach
    void setUp() {
        users = mock(UserStore.class);
        credentials = mock(CredentialStore.class);
        sessions = mock(SessionStore.class);
        factors = mock(FactorService.class);
        attempts = mock(AttemptTracker.class);
        cutoff = mock(TokenCutoffPolicy.class);
        alice = new BaseUser();
        alice.setId("u1");
        alice.setEmail("alice@x.com");
        alice.setStatus("ACTIVE");
        credential = new UserCredential("u1");
        credential.setPasswordHash(ENCODER.encode("correct-horse"));
        when(users.findById("u1")).thenReturn(Optional.of(alice));
        when(credentials.findByUserId("u1")).thenReturn(Optional.of(credential));

        controller = new TskAccountController(users, credentials, mock(AuthorizationResolver.class),
                mock(dev.tsk.auth.core.util.AuthCookies.class), mock(dev.tsk.auth.core.account.SignInMethods.class));
        controller.setSessionStore(sessions);
        controller.setAttemptTracker(attempts);
        controller.setTokenCutoffPolicy(cutoff);
        controller.setFactorService(() -> factors);

        caller = new UsernamePasswordAuthenticationToken("u1", null, List.of());
        caller.setDetails(new TskAuthDetails(new MockHttpServletRequest(), "SE-current"));
    }

    private static AccountApi.DeleteAccountRequest withPassword(String password) {
        AccountApi.DeleteAccountRequest body = new AccountApi.DeleteAccountRequest();
        body.setPassword(password);
        return body;
    }

    // ── password change ───────────────────────────────────────────────────────

    @Test
    void changingThePasswordEndsEveryOtherSessionButNotTheCurrentOne() {
        AccountApi.ChangePasswordRequest body = new AccountApi.ChangePasswordRequest();
        body.setCurrentPassword("correct-horse");
        body.setNewPassword("a-brand-new-password");

        assertThat(controller.changePassword("u1", body, caller, new MockHttpServletRequest()).getStatusCode())
                .isEqualTo(HttpStatus.OK);

        verify(sessions).revokeAllByUserIdExcept("u1", "SE-current");
        verify(sessions, never()).revokeAllByUserId("u1");
    }

    @Test
    void aWrongCurrentPasswordEndsNothing() {
        AccountApi.ChangePasswordRequest body = new AccountApi.ChangePasswordRequest();
        body.setCurrentPassword("wrong");
        body.setNewPassword("a-brand-new-password");

        assertThat(controller.changePassword("u1", body, caller, new MockHttpServletRequest()).getStatusCode())
                .isEqualTo(HttpStatus.UNAUTHORIZED);

        verify(sessions, never()).revokeAllByUserIdExcept(any(), any());
    }

    // ── self-delete ───────────────────────────────────────────────────────────

    @Test
    void deletingTheAccountNeedsThePassword() {
        MockHttpServletResponse response = new MockHttpServletResponse();

        assertThat(controller.delete("u1", null, caller, response, new MockHttpServletRequest()).getStatusCode())
                .isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(controller.delete("u1", withPassword("wrong"), caller, response, new MockHttpServletRequest()).getStatusCode())
                .isEqualTo(HttpStatus.UNAUTHORIZED);

        verify(users, never()).save(any());
        assertThat(alice.isDeleted()).isFalse();
    }

    @Test
    void theRightPasswordDeletesTheAccountAndEndsItsSessionsAndTokens() {
        MockHttpServletResponse response = new MockHttpServletResponse();

        assertThat(controller.delete("u1", withPassword("correct-horse"), caller, response, new MockHttpServletRequest())
                .getStatusCode()).isEqualTo(HttpStatus.OK);

        assertThat(alice.isDeleted()).isTrue();
        verify(sessions).revokeAllByUserId("u1");
        verify(cutoff).revokeAllTokens("u1");
    }

    @Test
    void anAccountWithoutAPasswordDeletesWithASecondFactorCode() {
        credential.setPasswordHash(null);
        when(factors.activeFactors("u1")).thenReturn(List.of(new dev.tsk.auth.core.model.Factor()));
        when(factors.verifyAny(alice, "123456")).thenReturn(true);
        MockHttpServletRequest request = new MockHttpServletRequest();
        MockHttpServletResponse response = new MockHttpServletResponse();

        assertThat(controller.delete("u1", null, caller, response, request).getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        request.addHeader("X-Step-Up-Code", "000000");
        assertThat(controller.delete("u1", null, caller, response, request).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);

        MockHttpServletRequest right = new MockHttpServletRequest();
        right.addHeader("X-Step-Up-Code", "123456");
        assertThat(controller.delete("u1", null, caller, response, right).getStatusCode()).isEqualTo(HttpStatus.OK);
    }

    // ── first password ────────────────────────────────────────────────────────

    @Test
    void aFirstPasswordNeedsASecondFactorCode_andWithoutAFactorPointsToRecovery() {
        credential.setPasswordHash(null);
        AccountApi.SetupCredentialRequest body = new AccountApi.SetupCredentialRequest();
        body.setPassword("a-brand-new-password");

        // no second factor at all: the way in is account recovery (it proves the mailbox)
        when(factors.activeFactors("u1")).thenReturn(List.of());
        var refused = controller.setUpCredentials("u1", body, caller, new MockHttpServletRequest());
        assertThat(refused.getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
        assertThat(String.valueOf(refused.getBody())).contains("recovery");
        verify(credentials, never()).save(any());

        // a second factor: its code is the proof
        when(factors.activeFactors("u1")).thenReturn(List.of(new dev.tsk.auth.core.model.Factor()));
        when(factors.verifyAny(alice, "123456")).thenReturn(true);
        MockHttpServletRequest withCode = new MockHttpServletRequest();
        withCode.addHeader("X-Step-Up-Code", "123456");
        assertThat(controller.setUpCredentials("u1", body, caller, withCode).getStatusCode()).isEqualTo(HttpStatus.CREATED);
    }

    @Test
    void aFailedConfirmationIsAudited_withoutTheSecretInIt() {
        dev.tsk.auth.core.port.AuthEventPublisher events = org.mockito.Mockito.mock(dev.tsk.auth.core.port.AuthEventPublisher.class);
        TskAccountController audited = new TskAccountController(users, credentials, mock(AuthorizationResolver.class),
                mock(dev.tsk.auth.core.util.AuthCookies.class), mock(dev.tsk.auth.core.account.SignInMethods.class), events, null);
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRequestURI("/v1/auth/accounts/u1");

        audited.delete("u1", withPassword("not-the-password"), caller, new MockHttpServletResponse(), request);

        org.mockito.ArgumentCaptor<dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent> e =
                org.mockito.ArgumentCaptor.forClass(dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent.class);
        verify(events).publish(e.capture());
        assertThat(e.getValue().type()).isEqualTo(dev.tsk.auth.core.port.AuthEventPublisher.EventType.STEP_UP_FAILED);
        assertThat(e.getValue().success()).isFalse();
        assertThat(e.getValue().metadata()).containsEntry("proof", "password").doesNotContainValue("not-the-password");
    }
}
