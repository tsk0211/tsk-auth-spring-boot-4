package dev.tsk.auth.autoconfigure.orchestrator;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.autoconfigure.authz.AuthorizationResolver;
import dev.tsk.auth.autoconfigure.security.InMemoryRateLimiter;
import dev.tsk.auth.core.model.AuthSessionModel;
import dev.tsk.auth.core.model.AuthState;
import dev.tsk.auth.core.model.AuthStepResult;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.port.AttemptTracker;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthStateStore;
import dev.tsk.auth.core.port.CookieEncryptor;
import dev.tsk.auth.core.port.RefreshTokenReuseDetector;
import dev.tsk.auth.core.port.SessionStore;
import dev.tsk.auth.core.port.SubscriptionPort;
import dev.tsk.auth.core.port.TokenService;
import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.core.provider.AuthProvider;
import dev.tsk.auth.core.model.SubscriptionInfo;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Per-account failure backoff (an attack from many addresses) and the order of checks in a refresh.
 */
class AuthOrchestratorHardeningTest {

    private SessionStore sessions;
    private TokenService tokens;
    private UserStore users;
    private AuthStateStore states;
    private CookieEncryptor cookies;
    private RefreshTokenReuseDetector reuse;
    private BaseUser alice;
    private boolean passwordIsRight;
    private AuthEventPublisher events;

    @BeforeEach
    void setUp() {
        passwordIsRight = false;
        events = mock(AuthEventPublisher.class);
        sessions = mock(SessionStore.class);
        when(sessions.recordRotation(any(), any(), anyLong(), any())).thenReturn(true);
        tokens = mock(TokenService.class);
        users = mock(UserStore.class);
        states = mock(AuthStateStore.class);
        cookies = mock(CookieEncryptor.class);
        reuse = mock(RefreshTokenReuseDetector.class);
        alice = new BaseUser();
        alice.setId("u1");
        alice.setEmail("alice@x.com");
        alice.setStatus("ACTIVE");
        when(users.findById("u1")).thenReturn(Optional.of(alice));
        when(tokens.getAccessExpiryMs()).thenReturn(300_000L);
        when(tokens.getRefreshExpiryMs()).thenReturn(604_800_000L);
        when(tokens.generateAccessToken(any(), any(), any(), any(), any())).thenReturn("access");
        when(tokens.generateRefreshToken(any(), any(), any(), anyLong())).thenReturn("refresh");
        when(cookies.encrypt(anyString())).thenReturn("enc");
    }

    private AuthOrchestrator orchestrator(SubscriptionPort subscription, boolean subscriptionOn, int accountMaxFailures) {
        AuthProvider password = new AuthProvider() {
            @Override public String type() { return "PASSWORD"; }
            @Override public boolean supports(String t) { return true; }
            @Override public AuthStepResult authenticate(AuthState state, Map<String, String> c) {
                return passwordIsRight ? AuthStepResult.complete(state.getUserId()) : AuthStepResult.failed("Invalid credentials");
            }
        };
        AuthorizationResolver authz = mock(AuthorizationResolver.class);
        when(authz.effectiveRole(any())).thenReturn("USER");
        when(authz.effectivePermissions(any(), any())).thenReturn(new ArrayList<>());
        when(authz.globalRoles(any())).thenReturn(new ArrayList<>());
        AuthOrchestrator o = new AuthOrchestrator(List.of(password), states, sessions, tokens, cookies, users,
                events, mock(AttemptTracker.class), reuse, null, subscription, new ObjectMapper(),
                subscriptionOn, false, authz, 3_600_000, 10);
        o.setAccountThrottle(new InMemoryRateLimiter(), accountMaxFailures, Duration.ofHours(1), null, null);
        return o;
    }

    private void login(String loginId) {
        AuthState s = new AuthState();
        s.setId(loginId);
        s.setUserId("u1");
        s.setStep(AuthState.Step.PRIMARY);
        s.setPrimaryType("PASSWORD");
        s.setExpiresAt(Instant.now().plusSeconds(300));
        when(states.get(loginId)).thenReturn(Optional.of(s));
    }

    private Object attempt(AuthOrchestrator o, int n, String ip) {
        String id = "LS" + n;
        login(id);
        return o.verify(id, "PASSWORD", "the-password", ip, "ua", false);
    }

    // ── per-account backoff ───────────────────────────────────────────────────

    @Test
    void failuresFromManyAddressesSwitchOnTheAccountBackoff() {
        AuthOrchestrator o = orchestrator(null, false, 5);
        for (int i = 0; i < 5; i++) attempt(o, i, "203.0.113." + i);   // five different addresses, one failure each

        passwordIsRight = true;                                         // even the right password ...
        Object result = attempt(o, 99, "198.51.100.77");                // ... from yet another new address
        assertThat(result).isInstanceOf(AuthStepResult.class);
        assertThat(((AuthStepResult) result).isFailed()).isTrue();
        assertThat(((AuthStepResult) result).getMessage()).contains("Try again later");
    }

    @Test
    void aDeviceTheUserIsAlreadySignedInOnCanStillSignIn() {
        AuthSessionModel known = new AuthSessionModel();
        known.setId("SE1");
        known.setUserId("u1");
        known.setIpAddress("192.0.2.10");
        when(sessions.findAllByUserId("u1")).thenReturn(List.of(known));
        when(sessions.findAllByUserId("u1")).thenReturn(List.of(known));
        AuthOrchestrator o = orchestrator(null, false, 5);
        for (int i = 0; i < 5; i++) attempt(o, i, "203.0.113." + i);

        passwordIsRight = true;
        Object result = attempt(o, 99, "192.0.2.10");                   // the user's own address
        assertThat(result).isNotInstanceOf(AuthStepResult.class);        // tokens were issued
    }

    @Test
    void zeroSwitchesTheBackoffOff() {
        AuthOrchestrator o = orchestrator(null, false, 0);
        for (int i = 0; i < 80; i++) attempt(o, i, "203.0.113." + (i % 200));
        passwordIsRight = true;
        assertThat(attempt(o, 999, "198.51.100.1")).isNotInstanceOf(AuthStepResult.class);
    }

    // ── refresh ordering ──────────────────────────────────────────────────────

    private void liveSession() {
        AuthSessionModel session = new AuthSessionModel();
        session.setId("SE1");
        session.setUserId("u1");
        session.setExpiresAt(Instant.now().plusSeconds(3600));
        when(sessions.findById("SE1")).thenReturn(Optional.of(session));
        when(cookies.decrypt("COOKIE")).thenReturn("jwt");
        when(tokens.validateRefreshToken("jwt")).thenReturn(Map.of("jti", "SE1", "sub", "u1", "tv", 0));
    }

    @Test
    void aRefreshRefusedForTheSubscriptionDoesNotMoveTheVersionOn() {
        liveSession();
        SubscriptionPort subscription = mock(SubscriptionPort.class);
        SubscriptionInfo expired = mock(SubscriptionInfo.class);
        when(expired.isSuspended()).thenReturn(false);
        when(expired.isLoginAllowed()).thenReturn(false);
        when(subscription.getForUser("u1")).thenReturn(expired);
        AuthOrchestrator o = orchestrator(subscription, true, 0);

        assertThat(o.refresh("COOKIE", "ip").success()).isFalse();

        verify(reuse, never()).tryAdvance(anyString(), anyLong());       // the honest retry later is not a "replay"
    }

    @Test
    void aGenuineReplayStillRevokesTheSession() {
        liveSession();
        when(reuse.tryAdvance("SE1", 0)).thenReturn(false);
        AuthOrchestrator o = orchestrator(null, false, 0);

        assertThat(o.refresh("COOKIE", "ip").success()).isFalse();

        verify(sessions).revokeById("SE1");
    }

    @Test
    void anInactiveUserIsRefusedBeforeTheVersionMoves() {
        liveSession();
        alice.setStatus("SUSPENDED");
        AuthOrchestrator o = orchestrator(null, false, 0);

        assertThat(o.refresh("COOKIE", "ip").success()).isFalse();

        verify(reuse, never()).tryAdvance(anyString(), anyLong());
    }

    // ── a second-factor message withheld by the cap is audited ────────────────

    @Test
    void aWithheldSecondFactorCodeIsAuditedAsRateLimited() {
        alice.setMfaEnabled(true);
        dev.tsk.auth.core.mfa.FactorService factorService = mock(dev.tsk.auth.core.mfa.FactorService.class);
        dev.tsk.auth.core.model.Factor sms = new dev.tsk.auth.core.model.Factor();
        sms.setId("FA1");
        sms.setUserId("u1");
        sms.setType("SMS");
        when(factorService.activeFactors("u1")).thenReturn(List.of(sms));
        when(factorService.defaultFactor(any())).thenReturn(Optional.of(sms));
        when(factorService.challenge(any(), any(), any())).thenReturn(Map.of("sent", false, "limited", true, "retryAfterSeconds", 600L));
        AuthOrchestrator o = orchestrator(null, false, 0);
        o.setFactorService(factorService);
        passwordIsRight = true;

        attempt(o, 1, "203.0.113.9");

        org.mockito.ArgumentCaptor<AuthEventPublisher.AuthEvent> e = org.mockito.ArgumentCaptor.forClass(AuthEventPublisher.AuthEvent.class);
        org.mockito.Mockito.verify(events, org.mockito.Mockito.atLeastOnce()).publish(e.capture());
        assertThat(e.getAllValues()).anyMatch(ev -> ev.type() == AuthEventPublisher.EventType.RATE_LIMITED
                && !ev.success() && "mfa-send".equals(ev.metadata().get("limit")));
        assertThat(e.getAllValues()).noneMatch(ev -> ev.type() == AuthEventPublisher.EventType.MFA_CHALLENGE_ISSUED);
    }

    // ── limits that stop a sign-in are audited ────────────────────────────────

    @Test
    void thePlansSessionLimitStoppingASignInIsAudited() {
        SubscriptionPort subscription = mock(SubscriptionPort.class);
        SubscriptionInfo ok = mock(SubscriptionInfo.class);
        when(ok.isSuspended()).thenReturn(false);
        when(ok.isLoginAllowed()).thenReturn(true);
        when(subscription.getForUser("u1")).thenReturn(ok);
        when(subscription.canCreateSession(any(), org.mockito.ArgumentMatchers.anyInt())).thenReturn(false);
        AuthOrchestrator o = orchestrator(subscription, true, 0);
        passwordIsRight = true;

        Object result = attempt(o, 1, "203.0.113.9");

        assertThat(((AuthStepResult) result).getMessage()).contains("Session limit reached");
        org.mockito.ArgumentCaptor<AuthEventPublisher.AuthEvent> e = org.mockito.ArgumentCaptor.forClass(AuthEventPublisher.AuthEvent.class);
        org.mockito.Mockito.verify(events, org.mockito.Mockito.atLeastOnce()).publish(e.capture());
        assertThat(e.getAllValues()).anyMatch(ev -> ev.type() == AuthEventPublisher.EventType.SUBSCRIPTION_LIMIT_REACHED
                && !ev.success() && "sessions".equals(ev.metadata().get("limit")));
    }
}
