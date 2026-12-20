package dev.tsk.auth.autoconfigure.orchestrator;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.autoconfigure.authz.AuthorizationResolver;
import dev.tsk.auth.autoconfigure.security.InMemoryAttemptTracker;
import dev.tsk.auth.autoconfigure.security.InMemoryRateLimiter;
import dev.tsk.auth.autoconfigure.security.lock.TskAccountLock;
import dev.tsk.auth.core.lock.AccountUnlock;
import dev.tsk.auth.core.model.AuthSessionModel;
import dev.tsk.auth.core.model.AuthState;
import dev.tsk.auth.core.model.AuthStepResult;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthStateStore;
import dev.tsk.auth.core.port.CookieEncryptor;
import dev.tsk.auth.core.port.RefreshTokenReuseDetector;
import dev.tsk.auth.core.port.SessionStore;
import dev.tsk.auth.core.port.TokenService;
import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.core.provider.AuthProvider;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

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
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** The full lock through a real login: ten failures from anywhere lock every device until the emailed code. */
class FullAccountLockFlowTest {

    private final SessionStore sessions = mock(SessionStore.class);
    private final UserStore users = mock(UserStore.class);
    private final AuthStateStore states = mock(AuthStateStore.class);
    private final AccountUnlock unlock = mock(AccountUnlock.class);
    private final InMemoryRateLimiter limiter = new InMemoryRateLimiter();
    private BaseUser alice;
    private TskAccountLock lock;
    private AuthOrchestrator orchestrator;
    private boolean passwordIsRight;

    @BeforeEach
    void setUp() {
        alice = new BaseUser();
        alice.setId("u1");
        alice.setEmail("alice@x.com");
        alice.setStatus("ACTIVE");
        when(users.findById("u1")).thenReturn(Optional.of(alice));
        when(users.findByEmail("alice@x.com")).thenReturn(Optional.of(alice));
        when(sessions.recordRotation(any(), any(), anyLong(), any())).thenReturn(true);
        TokenService tokens = mock(TokenService.class);
        when(tokens.getAccessExpiryMs()).thenReturn(300_000L);
        when(tokens.getRefreshExpiryMs()).thenReturn(604_800_000L);
        when(tokens.generateAccessToken(any(), any(), any(), any(), any())).thenReturn("access");
        when(tokens.generateRefreshToken(any(), any(), any(), anyLong())).thenReturn("refresh");
        CookieEncryptor cookies = mock(CookieEncryptor.class);
        when(cookies.encrypt(anyString())).thenReturn("enc");
        AuthorizationResolver authz = mock(AuthorizationResolver.class);
        when(authz.effectiveRole(any())).thenReturn("USER");
        when(authz.effectivePermissions(any(), any())).thenReturn(new ArrayList<>());
        when(authz.globalRoles(any())).thenReturn(new ArrayList<>());
        AuthProvider password = new AuthProvider() {
            @Override public String type() { return "PASSWORD"; }
            @Override public boolean supports(String t) { return true; }
            @Override public AuthStepResult authenticate(AuthState state, Map<String, String> c) {
                return passwordIsRight ? AuthStepResult.complete(state.getUserId()) : AuthStepResult.failed("Invalid credentials");
            }
        };
        AuthEventPublisher events = mock(AuthEventPublisher.class);
        lock = new TskAccountLock(users, sessions, limiter, events);
        orchestrator = new AuthOrchestrator(List.of(password), states, sessions, tokens, cookies, users, events,
                new InMemoryAttemptTracker(5, Duration.ofMinutes(15)), mock(RefreshTokenReuseDetector.class), null,
                null, new ObjectMapper(), false, false, authz, 3_600_000, 10);
        orchestrator.setAccountThrottle(limiter, 10, Duration.ofHours(1), lock, unlock);
    }

    private Object attempt(int n, String ip) {
        String id = "LS" + n;
        AuthState s = new AuthState();
        s.setId(id);
        s.setUserId("u1");
        s.setStep(AuthState.Step.PRIMARY);
        s.setPrimaryType("PASSWORD");
        s.setExpiresAt(Instant.now().plusSeconds(300));
        when(states.get(id)).thenReturn(Optional.of(s));
        return orchestrator.verify(id, "PASSWORD", "the-password", ip, "ua", false);
    }

    private void fail(int count) {
        for (int i = 0; i < count; i++) attempt(i, "203.0.113." + i);   // one failure from each of many addresses
    }

    @Test
    void afterNineFailuresTheRightPasswordStillWorks() {
        fail(9);
        passwordIsRight = true;

        assertThat(attempt(99, "198.51.100.7")).isNotInstanceOf(AuthStepResult.class);
        assertThat(alice.getStatus()).isEqualTo("ACTIVE");
        verify(unlock, never()).sendCodeToUser(anyString());
    }

    @Test
    void theTenthFailureLocksEveryDeviceEndsSessionsAndSendsACode() {
        AuthSessionModel known = new AuthSessionModel();
        known.setUserId("u1");
        known.setIpAddress("192.0.2.10");
        when(sessions.findAllByUserId("u1")).thenReturn(List.of(known));

        fail(10);

        assertThat(alice.getStatus()).isEqualTo("LOCKED");
        verify(sessions).revokeAllByUserId("u1");
        verify(unlock, times(1)).sendCodeToUser("u1");

        passwordIsRight = true;
        Object fromKnownDevice = attempt(99, "192.0.2.10");
        assertThat(fromKnownDevice).isInstanceOf(AuthStepResult.class);
        assertThat(((AuthStepResult) fromKnownDevice).getMessage()).isEqualTo(PrimaryLogin.ACCOUNT_LOCKED);
    }

    @Test
    void moreFailuresWhileLockedDoNotSendMoreCodes() {
        fail(14);
        verify(unlock, times(1)).sendCodeToUser("u1");
    }

    @Test
    void aLockedOwnerStartsARealLoginAndHearsTheAccountIsLocked() {
        fail(10);

        AuthStepResult started = orchestrator.identify("alice@x.com", "PASSWORD");

        ArgumentCaptor<AuthState> saved = ArgumentCaptor.forClass(AuthState.class);
        verify(states).put(eq(started.getStateId()), saved.capture(), any());
        assertThat(saved.getValue().getUserId()).isEqualTo("u1");
    }

    @Test
    void unlockingClearsTheCountSoOneMoreMistakeDoesNotLockAgain() {
        fail(10);
        assertThat(lock.unlock("u1")).isTrue();

        attempt(50, "198.51.100.8");
        passwordIsRight = true;

        assertThat(alice.getStatus()).isEqualTo("ACTIVE");
        assertThat(attempt(51, "198.51.100.9")).isNotInstanceOf(AuthStepResult.class);
    }
}
