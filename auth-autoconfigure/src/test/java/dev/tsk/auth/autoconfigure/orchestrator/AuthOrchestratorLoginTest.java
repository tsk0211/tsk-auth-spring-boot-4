package dev.tsk.auth.autoconfigure.orchestrator;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.autoconfigure.authz.AuthorizationResolver;
import dev.tsk.auth.core.model.AuthSessionModel;
import dev.tsk.auth.core.model.AuthState;
import dev.tsk.auth.core.model.AuthStepResult;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.notify.NewDeviceAlerts;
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
 * The real password-login path: what goes into the access token (email_verified / phone_number_verified) and
 * when a "new device" alert is raised.
 */
class AuthOrchestratorLoginTest {

    private static final String WIN_CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36";
    private static final String IPHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Version/17.0 Mobile/15E148 Safari/604.1";

    private SessionStore sessions;
    private TokenService tokens;
    private UserStore users;
    private AuthEventPublisher events;
    private AuthStateStore states;
    private BaseUser user;

    @BeforeEach
    void setUp() {
        sessions = mock(SessionStore.class);
        when(sessions.recordRotation(any(), any(), anyLong(), any())).thenReturn(true);
        tokens = mock(TokenService.class);
        users = mock(UserStore.class);
        events = mock(AuthEventPublisher.class);
        states = mock(AuthStateStore.class);

        user = new BaseUser();
        user.setId("u1");
        user.setEmail("u1@x.com");
        when(users.findById("u1")).thenReturn(Optional.of(user));

        when(tokens.getAccessExpiryMs()).thenReturn(300_000L);
        when(tokens.getRefreshExpiryMs()).thenReturn(604_800_000L);
        when(tokens.generateAccessToken(any(), any(), any(), any(), any())).thenReturn("access");
        when(tokens.generateRefreshToken(any(), any(), any(), org.mockito.ArgumentMatchers.anyLong())).thenReturn("refresh");
    }

    private AuthState primaryState() {
        AuthState s = new AuthState();
        s.setId("st1");
        s.setUserId("u1");
        s.setStep(AuthState.Step.PRIMARY);
        s.setPrimaryType("PASSWORD");
        s.setExpiresAt(Instant.now().plusSeconds(300));
        when(states.get("st1")).thenReturn(Optional.of(s));
        return s;
    }

    private AuthOrchestrator orchestrator(NewDeviceAlerts alerts) {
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
        return new AuthOrchestrator(List.of(password), states, sessions, tokens, cookies, users, events,
                mock(AttemptTracker.class), mock(), null, null, new ObjectMapper(), false, false, authz, 3_600_000, 10, alerts);
    }

    private NewDeviceAlerts alerts() { return new NewDeviceAlerts(events, null, Runnable::run); }

    private static AuthSessionModel previous(String ua, boolean revoked) {
        AuthSessionModel s = new AuthSessionModel();
        s.setId("old");
        s.setUserId("u1");
        s.setDeviceInfo(ua);
        s.setRevoked(revoked);
        return s;
    }

    private void login(AuthOrchestrator o, String ua) {
        Object r = o.verify("st1", "PASSWORD", "pw", "203.0.113.9", ua, false);
        assertThat(r).isInstanceOf(dev.tsk.auth.core.model.AuthTokenPair.class);
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> accessClaims() {
        ArgumentCaptor<Map<String, Object>> c = ArgumentCaptor.forClass(Map.class);
        verify(tokens).generateAccessToken(any(), any(), any(), any(), c.capture());
        return c.getValue();
    }

    private List<EventType> published() {
        ArgumentCaptor<AuthEvent> c = ArgumentCaptor.forClass(AuthEvent.class);
        verify(events, org.mockito.Mockito.atLeast(0)).publish(c.capture());
        return c.getAllValues().stream().map(AuthEvent::type).toList();
    }

    // ── verified-contact claims ───────────────────────────────────────────────

    @Test
    void theAccessTokenCarriesTheVerifiedFlagsFromTheUser() {
        user.setEmailVerified(true);
        user.setPhoneVerified(false);
        primaryState();
        login(orchestrator(null), WIN_CHROME);
        assertThat(accessClaims()).containsEntry("email_verified", true).containsEntry("phone_number_verified", false);
    }

    @Test
    void anUnverifiedUserGetsFalseNotAMissingClaim() {
        primaryState();
        login(orchestrator(null), WIN_CHROME);
        assertThat(accessClaims()).containsEntry("email_verified", false);
    }

    @Test
    void aRefreshPicksUpAVerificationCompletedSinceLogin() {
        user.setEmailVerified(true);   // verified after the original login
        AuthSessionModel s = new AuthSessionModel();
        s.setId("sess1");
        s.setUserId("u1");
        s.setExpiresAt(Instant.now().plusSeconds(86400));
        s.setCreatedAt(Instant.now());
        s.setRefreshTtlMs(604_800_000L);
        when(sessions.findById("sess1")).thenReturn(Optional.of(s));
        var cookies = mock(CookieEncryptor.class);
        when(cookies.decrypt("cookie")).thenReturn("raw");
        when(cookies.encrypt(anyString())).thenReturn("enc2");
        when(tokens.validateRefreshToken("raw")).thenReturn(Map.of("jti", "sess1", "sub", "u1", "tv", 0L));
        var reuse = mock(dev.tsk.auth.core.port.RefreshTokenReuseDetector.class);
        when(reuse.tryAdvance("sess1", 0L)).thenReturn(true);
        AuthorizationResolver authz = mock(AuthorizationResolver.class);
        when(authz.effectiveRole(any())).thenReturn("USER");
        when(authz.effectivePermissions(any(), any())).thenReturn(new ArrayList<>());
        when(authz.globalRoles(any())).thenReturn(new ArrayList<>());
        AuthOrchestrator o = new AuthOrchestrator(new ArrayList<>(), states, sessions, tokens, cookies, users,
                events, mock(AttemptTracker.class), reuse, null, null, new ObjectMapper(), false, false, authz, 3_600_000, 10);

        assertThat(o.refresh("cookie", "203.0.113.9").success()).isTrue();
        assertThat(accessClaims()).containsEntry("email_verified", true);
    }

    // ── new-device alert on the login path ────────────────────────────────────

    @Test
    void aFirstEverLoginRaisesNoAlert() {
        primaryState();
        when(sessions.findAllByUserId("u1")).thenReturn(List.of());
        login(orchestrator(alerts()), WIN_CHROME);
        assertThat(published()).doesNotContain(EventType.NEW_DEVICE_LOGIN);
    }

    @Test
    void aKnownDeviceRaisesNoAlert() {
        primaryState();
        when(sessions.findAllByUserId("u1")).thenReturn(List.of(previous(WIN_CHROME, true)));
        login(orchestrator(alerts()), WIN_CHROME);
        assertThat(published()).doesNotContain(EventType.NEW_DEVICE_LOGIN);
    }

    @Test
    void aNewDeviceRaisesExactlyOneAlertWithTheDevice() {
        primaryState();
        when(sessions.findAllByUserId("u1")).thenReturn(List.of(previous(WIN_CHROME, false)));
        login(orchestrator(alerts()), IPHONE);
        assertThat(published().stream().filter(t -> t == EventType.NEW_DEVICE_LOGIN).count()).isEqualTo(1);
        ArgumentCaptor<AuthEvent> c = ArgumentCaptor.forClass(AuthEvent.class);
        verify(events, org.mockito.Mockito.atLeastOnce()).publish(c.capture());
        AuthEvent alert = c.getAllValues().stream().filter(e -> e.type() == EventType.NEW_DEVICE_LOGIN).findFirst().orElseThrow();
        assertThat(alert.metadata().get("device")).containsIgnoringCase("iPhone");
        assertThat(alert.ipAddress()).isEqualTo("203.0.113.9");
    }

    @Test
    void theHistoryIsReadBeforeThisLoginsSessionIsSaved() {
        primaryState();
        java.util.concurrent.atomic.AtomicBoolean saved = new java.util.concurrent.atomic.AtomicBoolean(false);
        List<Boolean> readAfterSave = new ArrayList<>();
        when(sessions.findAllByUserId("u1")).thenAnswer(i -> {
            readAfterSave.add(saved.get());
            return List.of(previous(WIN_CHROME, false));
        });
        when(sessions.create(any())).thenAnswer(i -> { saved.set(true); return i.getArgument(0); });

        login(orchestrator(alerts()), IPHONE);

        assertThat(readAfterSave).isNotEmpty().containsOnly(false);        // else this device would always match itself
        assertThat(published()).contains(EventType.NEW_DEVICE_LOGIN);       // ...and the alert still fires
    }

    @Test
    void switchedOffAlertsMeanNoHistoryReadAndNoEvent() {
        primaryState();
        login(orchestrator(null), IPHONE);
        assertThat(published()).doesNotContain(EventType.NEW_DEVICE_LOGIN);
    }

    @Test
    void aFailingHistoryReadForTheAlertDoesNotFailTheLogin() {
        primaryState();
        // the 1st read belongs to the session-limit check (must work); the 2nd is the alert's own read, which fails
        when(sessions.findAllByUserId("u1"))
                .thenReturn(List.of())
                .thenThrow(new IllegalStateException("db hiccup"));
        login(orchestrator(alerts()), IPHONE);   // asserts a token pair came back
        assertThat(published()).doesNotContain(EventType.NEW_DEVICE_LOGIN);
    }

    // ── session cap (10 in this setup) ────────────────────────────────────────

    private void tenSessionsEndingAt(Instant expiresAt) {
        List<AuthSessionModel> all = new ArrayList<>();
        for (int i = 0; i < 10; i++) {
            AuthSessionModel s = previous(WIN_CHROME, false);
            s.setId("s" + i);
            s.setExpiresAt(expiresAt);
            all.add(s);
        }
        when(sessions.findAllByUserId("u1")).thenReturn(all);
    }

    @Test
    void expiredSessionsDoNotCountTowardTheCap() {
        tenSessionsEndingAt(Instant.now().minusSeconds(60));
        primaryState();
        login(orchestrator(null), WIN_CHROME);
    }

    @Test
    void liveSessionsStillCountTowardTheCap() {
        tenSessionsEndingAt(Instant.now().plusSeconds(3600));
        primaryState();
        Object r = orchestrator(null).verify("st1", "PASSWORD", "pw", "203.0.113.9", WIN_CHROME, false);
        assertThat(r).isNotInstanceOf(dev.tsk.auth.core.model.AuthTokenPair.class);
    }
}
