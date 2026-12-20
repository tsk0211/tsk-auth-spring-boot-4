package dev.tsk.auth.autoconfigure.orchestrator;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.autoconfigure.authz.AuthorizationResolver;
import dev.tsk.auth.core.mfa.FactorService;
import dev.tsk.auth.core.model.AuthState;
import dev.tsk.auth.core.model.AuthStepResult;
import dev.tsk.auth.core.model.AuthTokenPair;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.Factor;
import dev.tsk.auth.core.model.FactorStatus;
import dev.tsk.auth.core.port.AttemptTracker;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.core.port.AuthStateStore;
import dev.tsk.auth.core.port.CookieEncryptor;
import dev.tsk.auth.core.port.SessionStore;
import dev.tsk.auth.core.port.TokenService;
import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.core.provider.AuthProvider;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.time.Instant;
import java.time.Duration;
import java.util.ArrayList;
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

/** The second-factor steps of login: parking at MFA_PENDING, challenging a factor, and verifying the answer. */
class AuthOrchestratorMfaTest {

    private SessionStore sessions;
    private TokenService tokens;
    private UserStore users;
    private AuthEventPublisher events;
    private AuthStateStore states;
    private FactorService factorService;
    private BaseUser user;
    private Factor totp;
    private Factor email;

    @BeforeEach
    void setUp() {
        sessions = mock(SessionStore.class);
        tokens = mock(TokenService.class);
        users = mock(UserStore.class);
        events = mock(AuthEventPublisher.class);
        states = mock(AuthStateStore.class);
        factorService = mock(FactorService.class);

        user = new BaseUser();
        user.setId("u1");
        user.setEmail("u1@x.com");
        user.setMfaEnabled(true);
        user.setMfaType("TOTP");
        when(users.findById("u1")).thenReturn(Optional.of(user));

        totp = factor("FA1", "TOTP", "Phone");
        email = factor("FA2", "EMAIL", null);
        when(factorService.activeFactors("u1")).thenReturn(List.of(totp, email));
        when(factorService.defaultFactor(any())).thenReturn(Optional.of(totp));
        when(factorService.challenge(any(), any(), anyString())).thenReturn(Map.of());

        when(tokens.getAccessExpiryMs()).thenReturn(300_000L);
        when(tokens.getRefreshExpiryMs()).thenReturn(604_800_000L);
        when(tokens.generateAccessToken(any(), any(), any(), any(), any())).thenReturn("access");
        when(tokens.generateRefreshToken(any(), any(), any(), org.mockito.ArgumentMatchers.anyLong())).thenReturn("refresh");
    }

    private static Factor factor(String id, String type, String label) {
        Factor f = new Factor();
        f.setId(id);
        f.setUserId("u1");
        f.setType(type);
        f.setLabel(label);
        f.setStatus(FactorStatus.ACTIVE);
        return f;
    }

    private AuthOrchestrator orchestrator(boolean withFactors) {
        AuthProvider password = new AuthProvider() {
            @Override public String type() { return "PASSWORD"; }
            @Override public boolean supports(String t) { return true; }
            @Override public AuthStepResult authenticate(AuthState state, Map<String, String> c) { return AuthStepResult.complete("u1"); }
        };
        AuthorizationResolver authz = mock(AuthorizationResolver.class);
        when(authz.effectiveRole(any())).thenReturn("USER");
        when(authz.effectivePermissions(any(), any())).thenReturn(new ArrayList<>());
        when(authz.globalRoles(any())).thenReturn(new ArrayList<>());
        CookieEncryptor cookies = mock(CookieEncryptor.class);
        when(cookies.encrypt(anyString())).thenReturn("enc");
        AuthOrchestrator o = new AuthOrchestrator(List.of(password), states, sessions, tokens, cookies, users, events,
                mock(AttemptTracker.class), mock(), null, null, new ObjectMapper(), false, false, authz, 3_600_000, 10);
        if (withFactors) o.setFactorService(factorService);
        return o;
    }

    private AuthState state(String step, boolean primaryVerified) {
        AuthState s = new AuthState();
        s.setId("st1");
        s.setUserId("u1");
        s.setStep(step);
        s.setPrimaryType("PASSWORD");
        s.setPrimaryVerified(primaryVerified);
        s.setIpAddress("203.0.113.9");
        s.setExpiresAt(Instant.now().plusSeconds(300));
        when(states.get("st1")).thenReturn(Optional.of(s));
        return s;
    }

    private List<EventType> published() {
        ArgumentCaptor<AuthEvent> c = ArgumentCaptor.forClass(AuthEvent.class);
        verify(events, org.mockito.Mockito.atLeast(0)).publish(c.capture());
        return c.getAllValues().stream().map(AuthEvent::type).toList();
    }

    // ── primary done → MFA step ────────────────────────────────────────────────

    @Test
    @SuppressWarnings("unchecked")
    void aUserWithFactorsIsParkedAtMfaPendingAndToldWhichFactorsExist() {
        AuthState s = state(AuthState.Step.PRIMARY, false);
        when(factorService.challenge(eq(user), eq(totp), anyString())).thenReturn(Map.of("hint", "open-your-app"));

        Object result = orchestrator(true).verify("st1", "PASSWORD", "pw", "203.0.113.9", "ua", false);

        AuthStepResult step = (AuthStepResult) result;
        assertThat(step.isMfaRequired()).isTrue();
        assertThat(step.getMfaType()).isEqualTo("TOTP");
        assertThat(step.getDetails()).containsEntry("factorId", "FA1").containsEntry("challenge", Map.of("hint", "open-your-app"));
        List<Map<String, Object>> shown = (List<Map<String, Object>>) step.getDetails().get("factors");
        assertThat(shown).extracting(m -> m.get("id")).containsExactly("FA1", "FA2");
        assertThat(shown.get(0)).containsEntry("label", "Phone").doesNotContainKey("data");

        assertThat(s.getStep()).isEqualTo(AuthState.Step.MFA_PENDING);
        assertThat(s.isPrimaryVerified()).isTrue();
        assertThat(s.getMfaType()).isEqualTo("TOTP");
        verify(states).put(eq("st1"), eq(s), any());
        assertThat(published()).contains(EventType.MFA_CHALLENGE_ISSUED);
        verify(tokens, never()).generateAccessToken(any(), any(), any(), any(), any());
    }

    @Test
    void aFailedChallengeSendDoesNotBlockTheLoginPage() {
        state(AuthState.Step.PRIMARY, false);
        when(factorService.challenge(any(), any(), anyString())).thenThrow(new IllegalStateException("smtp down"));

        AuthStepResult step = (AuthStepResult) orchestrator(true).verify("st1", "PASSWORD", "pw", "203.0.113.9", "ua", false);

        assertThat(step.isMfaRequired()).isTrue();
        assertThat(step.getDetails()).doesNotContainKey("challenge").containsKey("factors");
    }

    @Test
    void mfaFlaggedButNoActiveFactorFailsClosed() {
        state(AuthState.Step.PRIMARY, false);
        when(factorService.activeFactors("u1")).thenReturn(List.of());
        when(factorService.defaultFactor(any())).thenReturn(Optional.empty());

        Object result = orchestrator(true).verify("st1", "PASSWORD", "pw", "203.0.113.9", "ua", false);

        assertThat(((AuthStepResult) result).isFailed()).isTrue();
        verify(tokens, never()).generateAccessToken(any(), any(), any(), any(), any());
    }

    @Test
    void mfaFlaggedWithoutAFactorServiceFailsClosed() {
        state(AuthState.Step.PRIMARY, false);

        Object result = orchestrator(false).verify("st1", "PASSWORD", "pw", "203.0.113.9", "ua", false);

        assertThat(((AuthStepResult) result).isFailed()).isTrue();
    }

    // ── answering ──────────────────────────────────────────────────────────────

    @Test
    void aCorrectAnswerFinishesTheLoginAndPassesTheNarrowingThrough() {
        state(AuthState.Step.MFA_PENDING, true);
        when(factorService.verify(user, "EMAIL", "FA2", "424242", "st1")).thenReturn(true);

        Object result = orchestrator(true).verifyMfa("st1", "EMAIL", "FA2", "424242");

        assertThat(result).isInstanceOf(AuthTokenPair.class);
        verify(states).delete("st1");
        assertThat(published()).contains(EventType.MFA_SUCCESS);
    }

    @Test
    void withNoTypeOrFactorGivenOnlyTheCodeIsChecked() {
        AuthState s = state(AuthState.Step.MFA_PENDING, true);
        s.setMfaType("TOTP");
        when(factorService.verify(user, "TOTP", null, "123456", "st1")).thenReturn(true);

        assertThat(orchestrator(true).verifyMfa("st1", null, null, "123456")).isInstanceOf(AuthTokenPair.class);
    }

    @Test
    void aWrongAnswerIsRejectedAndRecorded() {
        state(AuthState.Step.MFA_PENDING, true);
        when(factorService.verify(any(), any(), any(), anyString(), anyString())).thenReturn(false);

        Object result = orchestrator(true).verifyMfa("st1", "TOTP", null, "000000");

        assertThat(((AuthStepResult) result).isFailed()).isTrue();
        verify(states, never()).delete(anyString());
        assertThat(published()).contains(EventType.MFA_FAILURE).doesNotContain(EventType.MFA_SUCCESS);
    }

    @Test
    void anAnswerBeforePrimaryAuthIsRejected() {
        state(AuthState.Step.PRIMARY, false);
        assertThat(((AuthStepResult) orchestrator(true).verifyMfa("st1", "TOTP", null, "123456")).isFailed()).isTrue();
        verify(factorService, never()).verify(any(), any(), any(), any(), any());
    }

    // ── switching factor ───────────────────────────────────────────────────────

    @Test
    void anotherFactorCanBeChallengedMidLogin() {
        state(AuthState.Step.MFA_PENDING, true);
        when(factorService.challenge(eq(user), eq(email), eq("st1"))).thenReturn(Map.of("sent", true));

        AuthStepResult step = orchestrator(true).challengeMfa("st1", "FA2");

        assertThat(step.isMfaRequired()).isTrue();
        assertThat(step.getMfaType()).isEqualTo("EMAIL");
        assertThat(step.getDetails()).containsEntry("factorId", "FA2").containsEntry("challenge", Map.of("sent", true));
    }

    @Test
    void challengingNeedsPrimaryAuthAndAFactorThatIsTheUsersOwn() {
        AuthOrchestrator o = orchestrator(true);

        state(AuthState.Step.PRIMARY, false);
        assertThat(o.challengeMfa("st1", "FA2").isFailed()).isTrue();

        state(AuthState.Step.MFA_PENDING, true);
        assertThat(o.challengeMfa("st1", "FA-of-someone-else").isFailed()).isTrue();
        verify(factorService, never()).challenge(any(), any(), anyString());
    }

    @Test
    void anExpiredStateIsRejected() {
        AuthState s = state(AuthState.Step.MFA_PENDING, true);
        s.setExpiresAt(Instant.now().minus(Duration.ofSeconds(5)));
        assertThat(orchestrator(true).challengeMfa("st1", "FA2").isGone()).isTrue();
        assertThat(((AuthStepResult) orchestrator(true).verifyMfa("st1", "TOTP", null, "1")).isGone()).isTrue();
    }
}
