package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.autoconfigure.registration.EmailDomainPolicy;
import dev.tsk.auth.autoconfigure.security.TokenCutoffPolicy;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.UserCredential;
import dev.tsk.auth.core.port.AttemptTracker;
import dev.tsk.auth.core.port.AuthEmailNotificationPort;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.core.port.CredentialStore;
import dev.tsk.auth.core.port.EmailVerificationPort;
import dev.tsk.auth.core.port.SessionStore;
import dev.tsk.auth.core.port.TokenCutoffStore;
import dev.tsk.auth.core.port.UserStore;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.security.Principal;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class AccountEmailControllerTest {

    static class Tracker implements AttemptTracker {
        final Map<String, Integer> fails = new HashMap<>();
        @Override public boolean isLocked(String key) { return fails.getOrDefault(key, 0) >= 3; }
        @Override public void recordFailure(String key) { fails.merge(key, 1, Integer::sum); }
        @Override public void recordSuccess(String key) { fails.remove(key); }
    }

    private final UserStore users = mock(UserStore.class);
    private final CredentialStore credentials = mock(CredentialStore.class);
    private final SessionStore sessions = mock(SessionStore.class);
    private final TokenCutoffStore cutoffStore = mock(TokenCutoffStore.class);
    private final Tracker tracker = new Tracker();
    private final List<AuthEvent> events = new ArrayList<>();
    private final EmailVerificationPort verification = mock(EmailVerificationPort.class);
    private final AuthEmailNotificationPort notifier = mock(AuthEmailNotificationPort.class);
    private BaseUser alice;
    private EmailDomainPolicy domainPolicy = EmailDomainPolicy.allowAll();

    @SuppressWarnings("unchecked")
    private MockMvc mvc(boolean withVerification) {
        ObjectProvider<EmailVerificationPort> verifications = mock(ObjectProvider.class);
        when(verifications.getIfAvailable()).thenReturn(withVerification ? verification : null);
        ObjectProvider<AuthEmailNotificationPort> notifiers = mock(ObjectProvider.class);
        when(notifiers.getIfAvailable()).thenReturn(notifier);
        return MockMvcBuilders.standaloneSetup(new TskAccountEmailController(users, credentials, sessions,
                new TokenCutoffPolicy(cutoffStore, Clock.systemUTC()), tracker, events::add, null,
                domainPolicy, verifications, notifiers)).build();
    }

    @BeforeEach
    void setUp() {
        alice = new BaseUser();
        alice.setId("u1");
        alice.setEmail("alice@example.com");
        alice.setEmailVerified(true);
        when(users.findById("u1")).thenReturn(Optional.of(alice));
        when(users.findByEmail(anyString())).thenReturn(Optional.empty());
        when(users.save(any(BaseUser.class))).thenAnswer(i -> i.getArgument(0));
        UserCredential cred = new UserCredential("u1");
        cred.setPasswordHash(new BCryptPasswordEncoder(12).encode("correct-horse"));
        when(credentials.findByUserId("u1")).thenReturn(Optional.of(cred));
    }

    private static final Principal ALICE = () -> "u1";

    private MockHttpServletRequestBuilder change(String body) {
        return put("/accounts/u1/email").principal(ALICE).contentType(MediaType.APPLICATION_JSON).content(body);
    }

    private static String body(String newEmail, String password, Boolean confirm) {
        return "{\"newEmail\":\"" + newEmail + "\"" + (password == null ? "" : ",\"password\":\"" + password + "\"")
                + (confirm == null ? "" : ",\"confirm\":" + confirm) + "}";
    }

    private void assertUntouched() {
        assertThat(alice.getEmail()).isEqualTo("alice@example.com");
        assertThat(alice.isEmailVerified()).isTrue();
        verify(sessions, never()).revokeAllByUserId(any());
        verify(cutoffStore, never()).setCutoff(any(), any());
        assertThat(events).isEmpty();
    }

    @Test
    void anotherAccountsEmailCannotBeChangedAndNoCallerIsRefused() throws Exception {
        mvc(true).perform(put("/accounts/someone-else/email").principal(ALICE).contentType(MediaType.APPLICATION_JSON)
                        .content(body("new@example.com", "correct-horse", true)))
                .andExpect(status().isForbidden());
        mvc(true).perform(put("/accounts/u1/email").contentType(MediaType.APPLICATION_JSON)
                        .content(body("new@example.com", "correct-horse", true)))
                .andExpect(status().isUnauthorized());
        assertUntouched();
    }

    @Test
    void theFirstStepOnlyWarnsAndChangesNothing() throws Exception {
        mvc(true).perform(change(body("New@Example.com", null, null)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.confirmationRequired").value(true))
                .andExpect(jsonPath("$.willSignOut").value(true))
                .andExpect(jsonPath("$.verificationRequired").value(true))
                .andExpect(jsonPath("$.newEmail").value("N***@example.com"))
                .andExpect(jsonPath("$.warning").value(org.hamcrest.Matchers.containsString("signs you out of every device")));
        mvc(true).perform(change(body("new@example.com", "correct-horse", false))).andExpect(jsonPath("$.confirmationRequired").value(true));
        assertUntouched();
    }

    @Test
    void confirmingChangesTheEmailUnverifiesItAndEndsEverySession() throws Exception {
        mvc(true).perform(change(body("New@Example.com", "correct-horse", true)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.emailChanged").value(true))
                .andExpect(jsonPath("$.signedOut").value(true))
                .andExpect(jsonPath("$.verificationRequired").value(true))
                .andExpect(jsonPath("$.newEmail").value("N***@example.com"));

        assertThat(alice.getEmail()).isEqualTo("New@example.com");          // domain lower-cased, local part kept
        assertThat(alice.isEmailVerified()).isFalse();
        verify(sessions).revokeAllByUserId("u1");                            // refresh is dead
        verify(cutoffStore).setCutoff(eq("u1"), any(Instant.class));         // and so is the live access token
        verify(verification).startEmailChangeVerification("u1");
        verify(notifier).sendEmailChangedNotice(eq("alice@example.com"), eq("N***@example.com"), any(Instant.class), any());
    }

    @Test
    void theEventNamesNeitherAddress() throws Exception {
        mvc(true).perform(change(body("new@example.com", "correct-horse", true))).andExpect(status().isOk());
        assertThat(events).hasSize(1);
        AuthEvent e = events.get(0);
        assertThat(e.type()).isEqualTo(EventType.EMAIL_CHANGED);
        assertThat(e.userId()).isEqualTo("u1");
        assertThat(e.metadata()).containsEntry("detail", "n***@example.com");
        assertThat(e.metadata().toString()).doesNotContain("alice@").doesNotContain("new@");
    }

    @Test
    void withoutAnEmailModuleItStillChangesAndSignsOutButSaysNoVerificationIsComing() throws Exception {
        mvc(false).perform(change(body("new@example.com", "correct-horse", true)))
                .andExpect(status().isOk()).andExpect(jsonPath("$.verificationRequired").value(false));
        assertThat(alice.getEmail()).isEqualTo("new@example.com");
        verify(sessions).revokeAllByUserId("u1");
    }

    @Test
    void aWrongPasswordChangesNothingAndIsRateLimited() throws Exception {
        MockMvc mvc = mvc(true);
        for (int i = 0; i < 3; i++) {
            mvc.perform(change(body("new@example.com", "wrong", true))).andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$.error").value("password_incorrect"));
        }
        mvc.perform(change(body("new@example.com", "correct-horse", true))).andExpect(status().isTooManyRequests());
        assertUntouched();
    }

    @Test
    void aMissingPasswordIsRefusedAtTheConfirmStep() throws Exception {
        mvc(true).perform(change(body("new@example.com", null, true))).andExpect(status().isUnauthorized());
        assertUntouched();
    }

    @Test
    void accountsWithoutAPasswordMustSetOneFirst() throws Exception {
        when(credentials.findByUserId("u1")).thenReturn(Optional.of(new UserCredential("u1")));
        mvc(true).perform(change(body("new@example.com", "anything", true)))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("password_required"));
        assertUntouched();
    }

    @Test
    void unusableAddressesAreRefusedBeforeAnythingElse() throws Exception {
        MockMvc mvc = mvc(true);
        for (String bad : new String[]{"not-an-email", "a b@example.com", "x@localhost", "a@b", ""}) {
            mvc.perform(change(body(bad, "correct-horse", true))).andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.error").value("invalid_email"));
        }
        mvc.perform(change(body("ALICE@Example.com", "correct-horse", true))).andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("same_email"));
        mvc.perform(put("/accounts/u1/email").principal(ALICE).contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isBadRequest());
        assertUntouched();
    }

    @Test
    void placeholderDomainsAreRefusedLikeAtSignUp() throws Exception {
        domainPolicy = new EmailDomainPolicy(false);
        MockMvc mvc = mvc(true);
        for (String reserved : new String[]{"x@example.com", "x@example.test", "x@mail.example.org", "x@a.localhost", "x@foo.invalid"}) {
            mvc.perform(change(body(reserved, "correct-horse", true))).andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.error").value("invalid_email"));
        }
        assertUntouched();
    }

    @Test
    void anAddressAnotherAccountUsesIsRefusedWithoutSayingWho() throws Exception {
        BaseUser bob = new BaseUser();
        bob.setId("u2");
        bob.setEmail("bob@example.com");
        when(users.findByEmail("bob@example.com")).thenReturn(Optional.of(bob));
        mvc(true).perform(change(body("bob@example.com", "correct-horse", true)))
                .andExpect(status().isConflict()).andExpect(jsonPath("$.error").value("email_unavailable"));
        assertUntouched();
    }

    @Test
    void aSaveRaceOnTheAddressIsA409AndSignsNobodyOut() throws Exception {
        when(users.save(any(BaseUser.class))).thenThrow(new IllegalStateException("duplicate key"));
        mvc(true).perform(change(body("new@example.com", "correct-horse", true))).andExpect(status().isConflict());
        verify(sessions, never()).revokeAllByUserId(any());
        assertThat(events).isEmpty();
    }

    @Test
    void aBrokenNotifierOrVerificationNeverUndoesTheChange() throws Exception {
        org.mockito.Mockito.doThrow(new IllegalStateException("smtp")).when(notifier).sendEmailChangedNotice(any(), any(), any(), any());
        org.mockito.Mockito.doThrow(new IllegalStateException("queue")).when(verification).startEmailChangeVerification(any());
        mvc(true).perform(change(body("new@example.com", "correct-horse", true))).andExpect(status().isOk());
        assertThat(alice.getEmail()).isEqualTo("new@example.com");
        verify(sessions).revokeAllByUserId("u1");
    }

    @Test
    void anonymousCallersGet401() throws Exception {
        mvc(true).perform(put("/accounts/u1/email").contentType(MediaType.APPLICATION_JSON).content(body("new@example.com", "x", true)))
                .andExpect(status().isUnauthorized());
    }
}
