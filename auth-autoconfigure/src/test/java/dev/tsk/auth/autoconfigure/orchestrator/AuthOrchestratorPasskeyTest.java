package dev.tsk.auth.autoconfigure.orchestrator;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.autoconfigure.authz.AuthorizationResolver;
import dev.tsk.auth.autoconfigure.store.InMemoryAuthStateStore;
import dev.tsk.auth.core.model.AuthStepResult;
import dev.tsk.auth.core.model.AuthTokenPair;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.port.AttemptTracker;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.core.port.CookieEncryptor;
import dev.tsk.auth.core.port.SessionStore;
import dev.tsk.auth.core.port.TokenService;
import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.core.provider.PasskeyLoginProvider;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** Passkey sign-in through the orchestrator: the login state, single use, failures alike, and the session. */
class AuthOrchestratorPasskeyTest {

    private static final String IP = "203.0.113.9";

    private InMemoryAuthStateStore states;
    private SessionStore sessions;
    private UserStore users;
    private AuthEventPublisher events;
    private AttemptTracker attempts;
    private FakePasskeys passkeys;
    private AuthOrchestrator orchestrator;
    private BaseUser alice;

    /** Answers "US-A" when the browser's answer is "good:" plus the request it was given. */
    static final class FakePasskeys implements PasskeyLoginProvider {
        final AtomicInteger finishes = new AtomicInteger();
        String account = "US-A";

        @Override public Challenge start() {
            String request = "req-" + System.nanoTime();
            return new Challenge(Map.of("publicKey", Map.of("challenge", request)), request);
        }

        @Override public Optional<String> finish(String request, String assertion) {
            finishes.incrementAndGet();
            return ("good:" + request).equals(assertion) ? Optional.of(account) : Optional.empty();
        }
    }

    @BeforeEach
    void setUp() {
        states = new InMemoryAuthStateStore();
        sessions = mock(SessionStore.class);
        users = mock(UserStore.class);
        events = mock(AuthEventPublisher.class);
        attempts = mock(AttemptTracker.class);
        TokenService tokens = mock(TokenService.class);
        when(tokens.getAccessExpiryMs()).thenReturn(300_000L);
        when(tokens.getRefreshExpiryMs()).thenReturn(604_800_000L);
        when(tokens.generateAccessToken(any(), any(), any(), any(), any())).thenReturn("access");
        when(tokens.generateRefreshToken(any(), any(), any(), org.mockito.ArgumentMatchers.anyLong())).thenReturn("refresh");
        CookieEncryptor cookies = mock(CookieEncryptor.class);
        when(cookies.encrypt(anyString())).thenReturn("enc");
        AuthorizationResolver authz = mock(AuthorizationResolver.class);
        when(authz.effectiveRole(any())).thenReturn("USER");
        when(authz.effectivePermissions(any(), any())).thenReturn(new ArrayList<>());
        when(authz.globalRoles(any())).thenReturn(new ArrayList<>());

        alice = new BaseUser();
        alice.setId("US-A");
        alice.setEmail("alice@example.com");
        alice.setMfaEnabled(true);   // a verified passkey stands for both factors
        when(users.findById("US-A")).thenReturn(Optional.of(alice));

        orchestrator = new AuthOrchestrator(List.of(), states, sessions, tokens, cookies, users, events,
                attempts, mock(), null, null, new ObjectMapper(), false, false, authz, 3_600_000, 10, null);
        passkeys = new FakePasskeys();
        orchestrator.setPasskeyLoginProvider(passkeys);
    }

    @SuppressWarnings("unchecked")
    private String requestOf(AuthOrchestrator.PasskeyLoginStart started) {
        return (String) ((Map<String, Object>) started.challenge().get("publicKey")).get("challenge");
    }

    @Test
    void offWithoutAProvider() {
        orchestrator.setPasskeyLoginProvider(null);
        assertThat(orchestrator.startPasskeyLogin()).isEmpty();
    }

    @Test
    void startKeepsTheRequestOnTheServerAndGivesTheBrowserItsOptions() {
        AuthOrchestrator.PasskeyLoginStart started = orchestrator.startPasskeyLogin().orElseThrow();

        assertThat(started.loginId()).isNotBlank();
        assertThat(states.get(started.loginId())).hasValueSatisfying(s -> {
            assertThat(s.getUserId()).isNull();
            assertThat(s.getPrimaryType()).isEqualTo(PasskeyLoginProvider.TYPE);
        });
    }

    @Test
    void aVerifiedPasskeySignsInWithoutASecondFactor() {
        AuthOrchestrator.PasskeyLoginStart started = orchestrator.startPasskeyLogin().orElseThrow();

        Object result = orchestrator.submitFactor(started.loginId(), null, null, "good:" + requestOf(started),
                IP, "agent", true);

        assertThat(result).isInstanceOf(AuthTokenPair.class);
        assertThat(((AuthTokenPair) result).userId()).isEqualTo("US-A");
        verify(sessions).create(any());
        ArgumentCaptor<AuthEvent> event = ArgumentCaptor.forClass(AuthEvent.class);
        verify(events, atLeastOnce()).publish(event.capture());
        assertThat(event.getAllValues()).anySatisfy(e -> {
            assertThat(e.type()).isEqualTo(EventType.LOGIN_SUCCESS);
            assertThat(e.userId()).isEqualTo("US-A");
        });
    }

    @Test
    void eachLoginAnswersOnce() {
        AuthOrchestrator.PasskeyLoginStart started = orchestrator.startPasskeyLogin().orElseThrow();
        String answer = "good:" + requestOf(started);

        assertThat(orchestrator.submitFactor(started.loginId(), null, null, "bad", IP, "agent", false))
                .isInstanceOfSatisfying(AuthStepResult.class, r -> assertThat(r.isFailed()).isTrue());
        assertThat(orchestrator.submitFactor(started.loginId(), null, null, answer, IP, "agent", false))
                .isInstanceOfSatisfying(AuthStepResult.class, r -> assertThat(r.isGone()).isTrue());
        assertThat(passkeys.finishes.get()).isEqualTo(1);
        verify(sessions, never()).create(any());
    }

    @Test
    void failuresReadAlikeAndCountAgainstTheAddress() {
        AuthOrchestrator.PasskeyLoginStart wrong = orchestrator.startPasskeyLogin().orElseThrow();
        Object badSignature = orchestrator.submitFactor(wrong.loginId(), null, null, "forged", IP, "agent", false);

        passkeys.account = "US-GONE";   // verifies, but the account no longer exists
        AuthOrchestrator.PasskeyLoginStart gone = orchestrator.startPasskeyLogin().orElseThrow();
        Object unknownAccount = orchestrator.submitFactor(gone.loginId(), null, null, "good:" + requestOf(gone),
                IP, "agent", false);

        assertThat(List.of(badSignature, unknownAccount)).allSatisfy(r ->
                assertThat(r).isInstanceOfSatisfying(AuthStepResult.class,
                        s -> assertThat(s.getMessage()).isEqualTo("Invalid credentials")));
        verify(attempts, org.mockito.Mockito.times(2)).recordFailure(anyString());
    }

    @Test
    void anInactiveAccountCannotSignIn() {
        alice.setStatus("SUSPENDED");
        AuthOrchestrator.PasskeyLoginStart started = orchestrator.startPasskeyLogin().orElseThrow();

        Object result = orchestrator.submitFactor(started.loginId(), null, null, "good:" + requestOf(started),
                IP, "agent", false);

        assertThat(result).isInstanceOfSatisfying(AuthStepResult.class,
                r -> assertThat(r.getMessage()).isEqualTo("Invalid credentials"));
        verify(sessions, never()).create(any());
    }

    @Test
    void aLockedAddressIsRefusedBeforeThePasskeyIsChecked() {
        when(attempts.isLocked(anyString())).thenReturn(true);
        AuthOrchestrator.PasskeyLoginStart started = orchestrator.startPasskeyLogin().orElseThrow();

        Object result = orchestrator.submitFactor(started.loginId(), null, null, "good:" + requestOf(started),
                IP, "agent", false);

        assertThat(result).isInstanceOfSatisfying(AuthStepResult.class, r -> assertThat(r.isFailed()).isTrue());
        assertThat(passkeys.finishes.get()).isZero();
    }
}
