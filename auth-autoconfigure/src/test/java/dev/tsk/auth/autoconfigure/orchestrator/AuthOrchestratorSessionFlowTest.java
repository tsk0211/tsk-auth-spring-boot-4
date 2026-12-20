package dev.tsk.auth.autoconfigure.orchestrator;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.autoconfigure.authz.AuthorizationResolver;
import dev.tsk.auth.core.mfa.FactorService;
import dev.tsk.auth.core.model.AuthState;
import dev.tsk.auth.core.model.AuthStepResult;
import dev.tsk.auth.core.model.AuthTokenPair;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.port.AttemptTracker;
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

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The shape of a login as the sessions API drives it: a login for a stranger looks like any other, a spent login is
 * gone, one door takes both the first and the second factor, and a refresh names the session it is for.
 */
class AuthOrchestratorSessionFlowTest {

    private SessionStore sessions;
    private TokenService tokens;
    private UserStore users;
    private AuthStateStore states;
    private AttemptTracker attempts;
    private CookieEncryptor cookies;
    private RefreshTokenReuseDetector reuse;
    private FactorService factorService;
    private BaseUser alice;

    @BeforeEach
    void setUp() {
        sessions = mock(SessionStore.class);
        when(sessions.recordRotation(any(), any(), anyLong(), any())).thenReturn(true);
        tokens = mock(TokenService.class);
        users = mock(UserStore.class);
        states = mock(AuthStateStore.class);
        attempts = mock(AttemptTracker.class);
        cookies = mock(CookieEncryptor.class);
        reuse = mock(RefreshTokenReuseDetector.class);
        factorService = mock(FactorService.class);

        alice = new BaseUser();
        alice.setId("u1");
        alice.setEmail("alice@x.com");
        alice.setStatus("ACTIVE");
        when(users.findById("u1")).thenReturn(Optional.of(alice));
        when(users.findByEmail("alice@x.com")).thenReturn(Optional.of(alice));
        when(users.findByEmail("nobody@x.com")).thenReturn(Optional.empty());
        when(users.findByUsername(anyString())).thenReturn(Optional.empty());

        when(tokens.getAccessExpiryMs()).thenReturn(300_000L);
        when(tokens.getRefreshExpiryMs()).thenReturn(604_800_000L);
        when(tokens.generateAccessToken(any(), any(), any(), any(), any())).thenReturn("access");
        when(tokens.generateRefreshToken(any(), any(), any(), anyLong())).thenReturn("refresh");
        when(cookies.encrypt(anyString())).thenReturn("enc");
    }

    private AuthOrchestrator orchestrator() {
        AuthProvider password = new AuthProvider() {
            @Override public String type() { return "PASSWORD"; }
            @Override public boolean supports(String t) { return true; }
            @Override public AuthStepResult authenticate(AuthState state, Map<String, String> c) {
                return AuthStepResult.complete(state.getUserId());
            }
        };
        AuthorizationResolver authz = mock(AuthorizationResolver.class);
        when(authz.effectiveRole(any())).thenReturn("USER");
        when(authz.effectivePermissions(any(), any())).thenReturn(new ArrayList<>());
        when(authz.globalRoles(any())).thenReturn(new ArrayList<>());
        AuthOrchestrator o = new AuthOrchestrator(List.of(password), states, sessions, tokens, cookies, users,
                mock(AuthEventPublisher.class), attempts, reuse, null, null, new ObjectMapper(),
                false, false, authz, 3_600_000, 10);
        o.setFactorService(factorService);
        return o;
    }

    private AuthState stored(String id, String step, String userId) {
        AuthState s = new AuthState();
        s.setId(id);
        s.setUserId(userId);
        s.setStep(step);
        s.setPrimaryType("PASSWORD");
        s.setPrimaryVerified(AuthState.Step.MFA_PENDING.equals(step));
        s.setMfaType("TOTP");
        s.setExpiresAt(Instant.now().plusSeconds(300));
        when(states.get(id)).thenReturn(Optional.of(s));
        return s;
    }

    private AuthState startedLogin() {
        ArgumentCaptor<AuthState> c = ArgumentCaptor.forClass(AuthState.class);
        verify(states).put(anyString(), c.capture(), any());
        return c.getValue();
    }

    // ── starting a login ───────────────────────────────────────────────────────

    @Test
    void aKnownAndAnUnknownAccountStartIdenticalLogins() {
        AuthStepResult real = orchestrator().identify("alice@x.com", "password");
        AuthState realState = startedLogin();

        AuthStepResult stranger = orchestrator().identify("nobody@x.com", "password");

        assertThat(real.isPending()).isTrue();
        assertThat(stranger.isPending()).isTrue();
        assertThat(stranger.getMessage()).isEqualTo(real.getMessage()).isEqualTo("PASSWORD");
        assertThat(stranger.getStateId()).hasSameSizeAs(real.getStateId()).startsWith("ls");
        assertThat(realState.getUserId()).isEqualTo("u1");
    }

    @Test
    void aSuspendedAccountIsADecoyToo() {
        alice.setStatus("SUSPENDED");
        assertThat(orchestrator().identify("alice@x.com", "password").isPending()).isTrue();
        assertThat(startedLogin().getUserId()).isNull();
    }

    @Test
    void aMethodNobodyOffersStillFailsBecauseThatSaysNothingAboutTheAccount() {
        assertThat(orchestrator().identify("alice@x.com", "carrier-pigeon").isFailed()).isTrue();
    }

    @Test
    void submittingToADecoyLoginFailsLikeWrongCredentialsAndCountsAgainstTheCaller() {
        stored("ls-decoy", AuthState.Step.PRIMARY, null);

        Object result = orchestrator().verify("ls-decoy", "PASSWORD", "guess", "203.0.113.9", "ua", false);

        assertThat(result).isInstanceOf(AuthStepResult.class);
        assertThat(((AuthStepResult) result).isFailed()).isTrue();
        assertThat(((AuthStepResult) result).getMessage()).isEqualTo("Invalid credentials");
        verify(attempts).recordFailure("203.0.113.9:null");
        verify(tokens, never()).generateAccessToken(any(), any(), any(), any(), any());
    }

    @Test
    void aCallerWhoKeepsGuessingAtDecoysIsLockedOutWithTheRealLockWording() {
        stored("ls-decoy", AuthState.Step.PRIMARY, null);
        when(attempts.isLocked("203.0.113.9:null")).thenReturn(true);

        AuthStepResult result = (AuthStepResult) orchestrator().verify("ls-decoy", "PASSWORD", "guess", "203.0.113.9", "ua", false);

        assertThat(result.getMessage()).startsWith("Too many failed attempts");
        verify(attempts, never()).recordFailure(anyString());
    }

    // ── one door for every factor ──────────────────────────────────────────────

    @Test
    void aLoginThatIsSpentOrNeverWasIsGoneOnEveryDoor() {
        AuthOrchestrator o = orchestrator();
        when(states.get("ls-gone")).thenReturn(Optional.empty());

        assertThat(((AuthStepResult) o.submitFactor("ls-gone", "PASSWORD", null, "x", "ip", "ua", false)).isGone()).isTrue();
        assertThat(o.loginStatus("ls-gone").isGone()).isTrue();
        assertThat(o.challengeMfa("ls-gone", "FA1").isGone()).isTrue();
        assertThat(((AuthStepResult) o.verifyMfa("ls-gone", null, null, "1")).isGone()).isTrue();
    }

    @Test
    void theFirstStepIsThePrimaryFactorAndTheSecondStepIsTheSecondFactor() {
        stored("ls-1", AuthState.Step.PRIMARY, "u1");
        Object first = orchestrator().submitFactor("ls-1", "PASSWORD", null, "pw", "ip", "ua", false);
        assertThat(first).isInstanceOf(AuthTokenPair.class);

        stored("ls-2", AuthState.Step.MFA_PENDING, "u1");
        when(factorService.verify(alice, "TOTP", "FA1", "123456", "ls-2")).thenReturn(true);
        Object second = orchestrator().submitFactor("ls-2", "TOTP", "FA1", "123456", "ip", "ua", false);
        assertThat(second).isInstanceOf(AuthTokenPair.class);
        verify(factorService).verify(alice, "TOTP", "FA1", "123456", "ls-2");
    }

    @Test
    void aSpentLoginCannotBeUsedAgainAfterItProducedASession() {
        stored("ls-1", AuthState.Step.PRIMARY, "u1");
        orchestrator().submitFactor("ls-1", "PASSWORD", null, "pw", "ip", "ua", false);
        verify(states).delete("ls-1");   // the login id is consumed: the next call finds nothing (410)
    }

    @Test
    void theStatusOfALoginSaysWhatItIsWaitingForWithoutNamingAnyone() {
        stored("ls-1", AuthState.Step.PRIMARY, "u1");
        stored("ls-d", AuthState.Step.PRIMARY, null);
        stored("ls-2", AuthState.Step.MFA_PENDING, "u1");
        AuthOrchestrator o = orchestrator();

        AuthStepResult real = o.loginStatus("ls-1");
        AuthStepResult decoy = o.loginStatus("ls-d");
        AuthStepResult mfa = o.loginStatus("ls-2");

        assertThat(real.isPending()).isTrue();
        assertThat(decoy.isPending()).isTrue();
        assertThat(decoy.getMessage()).isEqualTo(real.getMessage());
        assertThat(mfa.isMfaRequired()).isTrue();
        assertThat(mfa.getUserId()).isNull();
    }

    @Test
    void whileTheSecondFactorIsPendingTheStatusListsTheAccountsFactorsAndSendsNothing() {
        stored("ls-2", AuthState.Step.MFA_PENDING, "u1");
        dev.tsk.auth.core.model.Factor totp = new dev.tsk.auth.core.model.Factor();
        totp.setId("f-totp");
        totp.setType("TOTP");
        dev.tsk.auth.core.model.Factor email = new dev.tsk.auth.core.model.Factor();
        email.setId("f-mail");
        email.setType("EMAIL_OTP");
        when(factorService.activeFactors("u1")).thenReturn(List.of(totp, email));

        AuthStepResult mfa = orchestrator().loginStatus("ls-2");

        assertThat(mfa.isMfaRequired()).isTrue();
        assertThat(mfa.getUserId()).isNull();
        assertThat(mfa.getDetails()).containsEntry("factorId", "f-totp");
        assertThat((List<?>) mfa.getDetails().get("factors")).hasSize(2);
        verify(factorService, never()).challenge(any(), any(), anyString());
    }

    // ── refresh names its session ──────────────────────────────────────────────

    @Test
    void aRefreshForAnotherSessionThanTheCookiesChangesNothing() {
        when(cookies.decrypt("COOKIE")).thenReturn("raw");
        when(tokens.validateRefreshToken("raw")).thenReturn(Map.of("jti", "SE1", "sub", "u1", "tv", 0L));

        AuthOrchestrator.RefreshResult result = orchestrator().refresh("COOKIE", "ip", "SEother");

        assertThat(result.isMismatch()).isTrue();
        verify(reuse, never()).tryAdvance(anyString(), anyLong());
        verify(sessions, never()).findById(anyString());
        verify(tokens, never()).generateAccessToken(any(), any(), any(), any(), any());
    }

    @Test
    void aRefreshForTheCookiesOwnSessionGoesThrough() {
        when(cookies.decrypt("COOKIE")).thenReturn("raw");
        when(tokens.validateRefreshToken("raw")).thenReturn(Map.of("jti", "SE1", "sub", "u1", "tv", 0L));
        var session = new dev.tsk.auth.core.model.AuthSessionModel();
        session.setId("SE1");
        session.setUserId("u1");
        session.setExpiresAt(Instant.now().plusSeconds(3600));
        session.setCreatedAt(Instant.now());
        when(sessions.findById("SE1")).thenReturn(Optional.of(session));
        when(reuse.tryAdvance(eq("SE1"), anyLong())).thenReturn(true);

        AuthOrchestrator.RefreshResult result = orchestrator().refresh("COOKIE", "ip", "SE1");

        assertThat(result.success()).isTrue();
        assertThat(result.sessionId()).isEqualTo("SE1");
    }

    @Test
    void theTwoArgumentRefreshStillWorksWithoutNamingASession() {
        when(cookies.decrypt("COOKIE")).thenReturn("raw");
        when(tokens.validateRefreshToken("raw")).thenReturn(Map.of("jti", "SE1", "sub", "u1", "tv", 0L));
        when(sessions.findById("SE1")).thenReturn(Optional.empty());
        assertThat(orchestrator().refresh("COOKIE", "ip").isMismatch()).isFalse();
    }
}
