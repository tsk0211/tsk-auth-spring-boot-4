package dev.tsk.auth.autoconfigure.orchestrator;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.autoconfigure.authz.AuthorizationResolver;
import dev.tsk.auth.autoconfigure.crypto.AesGcmCookieEncryptor;
import dev.tsk.auth.core.model.AuthSessionModel;
import dev.tsk.auth.core.model.AuthTokenPair;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.port.AttemptTracker;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.core.port.CookieEncryptor;
import dev.tsk.auth.core.port.IpGeolocationService;
import dev.tsk.auth.core.port.RefreshTokenReuseDetector;
import dev.tsk.auth.core.port.SessionStore;
import dev.tsk.auth.core.port.SubscriptionPort;
import dev.tsk.auth.core.port.TokenService;
import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.core.provider.AuthProvider;
import dev.tsk.auth.core.provider.MfaProvider;
import io.jsonwebtoken.JwtException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Test suite for AuthOrchestrator.refresh() — the refresh-token rotation and
 * reuse-detection flow. Also tests the checkLoginAllowed() method indirectly
 * through the login paths to verify the baseline concurrent-session cap.
 */
class AuthOrchestratorRefreshTest {

    /**
     * Shared fixtures for refresh tests.
     */
    abstract static class RefreshTestBase {
        protected SessionStore sessionStore;
        protected TokenService tokenService;
        protected CookieEncryptor cookieEncryptor;
        protected UserStore userStore;
        protected AuthEventPublisher eventPublisher;
        protected RefreshTokenReuseDetector reuseDetector;
        protected AuthorizationResolver authz;
        protected IpGeolocationService geoService;
        protected SubscriptionPort subscriptionPort;
        protected ObjectMapper objectMapper;
        protected AuthOrchestrator orchestrator;

        protected String sessionId = "session-123";
        protected String userId = "user-456";
        protected String ipAddress = "192.168.1.1";

        @BeforeEach
        void setUp() {
            sessionStore = mock(SessionStore.class);
            when(sessionStore.recordRotation(any(), any(), anyLong(), any())).thenReturn(true);
            tokenService = mock(TokenService.class);
            cookieEncryptor = mock(CookieEncryptor.class);
            userStore = mock(UserStore.class);
            eventPublisher = mock(AuthEventPublisher.class);
            reuseDetector = mock(RefreshTokenReuseDetector.class);
            authz = mock(AuthorizationResolver.class);
            geoService = null;  // Not used in refresh tests
            subscriptionPort = null;  // Disabled
            objectMapper = new ObjectMapper();

            AttemptTracker attemptTracker = mock(AttemptTracker.class);

            orchestrator = new AuthOrchestrator(
                    new ArrayList<>(),  // authProviders
                    mock(),             // authStateStore
                    sessionStore,
                    tokenService,
                    cookieEncryptor,
                    userStore,
                    eventPublisher,
                    attemptTracker,
                    reuseDetector,
                    geoService,
                    subscriptionPort,
                    objectMapper,
                    false,              // subscriptionEnabled = false
                    false,              // subscriptionInJwt = false
                    authz,
                    3600000,            // shortRefreshExpiryMs = 1 hour
                    10                  // maxConcurrentSessions = 10
            );

            // Default mocks: tokenService returns config values
            when(tokenService.getAccessExpiryMs()).thenReturn(300_000L);  // 5 min
            when(tokenService.getRefreshExpiryMs()).thenReturn(604_800_000L);  // 7 days

            // Default mocks: authz returns empty/minimal data
            when(authz.effectiveRole(any())).thenReturn("USER");
            when(authz.effectivePermissions(any(), any())).thenReturn(new ArrayList<>());
            when(authz.globalRoles(any())).thenReturn(new ArrayList<>());
        }

        protected Map<String, Object> buildRefreshTokenClaims(long tokenVersion) {
            Map<String, Object> claims = new HashMap<>();
            claims.put("jti", sessionId);
            claims.put("sub", userId);
            claims.put("tv", tokenVersion);
            claims.put("token_use", "refresh");
            return claims;
        }

        protected AuthSessionModel buildValidSession() {
            AuthSessionModel session = new AuthSessionModel();
            session.setId(sessionId);
            session.setUserId(userId);
            session.setExpiresAt(Instant.now().plusSeconds(86400));
            session.setCreatedAt(Instant.now());
            session.setRefreshTtlMs(604_800_000L);  // 7 days
            return session;
        }

        protected BaseUser buildValidUser() {
            BaseUser user = new BaseUser();
            user.setId(userId);
            user.setEmail("test@example.com");
            user.setUsername("testuser");
            user.setMfaEnabled(false);
            return user;
        }
    }

    /**
     * Tests for the normal refresh flow: valid session, valid token version,
     * new tokens issued.
     */
    @Nested
    @DisplayName("AuthOrchestrator.refresh() — Normal Flow")
    class NormalRefreshFlow extends RefreshTestBase {

        @Test
        @DisplayName("Valid session + current token version → new access token issued")
        void normalRefreshIssuedNewAccessToken() {
            // Setup: encrypted cookie → decrypted refresh JWT
            String encryptedCookie = "encrypted-cookie-value";
            String rawRefreshJwt = "raw.refresh.jwt";
            when(cookieEncryptor.decrypt(encryptedCookie)).thenReturn(rawRefreshJwt);

            // Setup: validate refresh token → extract claims with tv=0
            Map<String, Object> claims = buildRefreshTokenClaims(0);
            when(tokenService.validateRefreshToken(rawRefreshJwt)).thenReturn(claims);

            // Setup: load session from store
            AuthSessionModel session = buildValidSession();
            when(sessionStore.findById(sessionId)).thenReturn(Optional.of(session));

            // Setup: reuse detector accepts version 0
            when(reuseDetector.tryAdvance(sessionId, 0)).thenReturn(true);

            // Setup: load user
            BaseUser user = buildValidUser();
            when(userStore.findById(userId)).thenReturn(Optional.of(user));

            // Setup: generate new access token
            String newAccessToken = "new-access-token";
            when(tokenService.generateAccessToken(anyString(), anyString(), anyString(),
                    any(List.class), any(Map.class))).thenReturn(newAccessToken);

            // Setup: generate new refresh token (with tv=1)
            String newRefreshJwt = "new-refresh.jwt";
            when(tokenService.generateRefreshToken(eq(userId), eq(sessionId), any(Instant.class), eq(1L)))
                    .thenReturn(newRefreshJwt);

            // Setup: encrypt new refresh token
            String newEncryptedCookie = "encrypted-new-cookie";
            when(cookieEncryptor.encrypt(newRefreshJwt)).thenReturn(newEncryptedCookie);

            // Execute
            AuthOrchestrator.RefreshResult result = orchestrator.refresh(encryptedCookie, ipAddress);

            // Verify: success
            assertThat(result.success()).isTrue();
            assertThat(result.accessToken()).isEqualTo(newAccessToken);
            assertThat(result.encryptedCookie()).isEqualTo(newEncryptedCookie);
            assertThat(result.error()).isNull();

            // Verify: session was updated
            verify(sessionStore).recordRotation(eq(sessionId), any(Instant.class), anyLong(), any(Instant.class));

            // Verify: event published
            verify(eventPublisher).publish(argThat(event ->
                    event.type() == EventType.TOKEN_REFRESH));
        }

        @Test
        @DisplayName("New refresh token carries version = presented + 1")
        void newRefreshTokenHasIncrementedVersion() {
            String encryptedCookie = "encrypted-cookie";
            String rawRefreshJwt = "raw.jwt";
            when(cookieEncryptor.decrypt(encryptedCookie)).thenReturn(rawRefreshJwt);

            Map<String, Object> claims = buildRefreshTokenClaims(5);  // presented version = 5
            when(tokenService.validateRefreshToken(rawRefreshJwt)).thenReturn(claims);

            AuthSessionModel session = buildValidSession();
            when(sessionStore.findById(sessionId)).thenReturn(Optional.of(session));

            when(reuseDetector.tryAdvance(sessionId, 5)).thenReturn(true);

            BaseUser user = buildValidUser();
            when(userStore.findById(userId)).thenReturn(Optional.of(user));

            when(tokenService.generateAccessToken(anyString(), anyString(), anyString(),
                    any(List.class), any(Map.class))).thenReturn("access-token");

            String newRefreshJwt = "new-refresh.jwt";
            when(tokenService.generateRefreshToken(eq(userId), eq(sessionId), any(Instant.class), eq(6L)))
                    .thenReturn(newRefreshJwt);

            when(cookieEncryptor.encrypt(newRefreshJwt)).thenReturn("encrypted-new");

            orchestrator.refresh(encryptedCookie, ipAddress);

            // Verify: generateRefreshToken was called with version = 5 + 1 = 6
            verify(tokenService).generateRefreshToken(eq(userId), eq(sessionId), any(Instant.class), eq(6L));
        }

        @Test
        @DisplayName("Session's lastActiveAt and rotatedAt are updated")
        void sessionMetadataUpdated() {
            String encryptedCookie = "encrypted";
            when(cookieEncryptor.decrypt(encryptedCookie)).thenReturn("raw.jwt");

            Map<String, Object> claims = buildRefreshTokenClaims(0);
            when(tokenService.validateRefreshToken("raw.jwt")).thenReturn(claims);

            AuthSessionModel session = buildValidSession();
            Instant beforeTest = Instant.now();
            when(sessionStore.findById(sessionId)).thenReturn(Optional.of(session));

            when(reuseDetector.tryAdvance(sessionId, 0)).thenReturn(true);

            BaseUser user = buildValidUser();
            when(userStore.findById(userId)).thenReturn(Optional.of(user));

            when(tokenService.generateAccessToken(anyString(), anyString(), anyString(),
                    any(List.class), any(Map.class))).thenReturn("access-token");
            when(tokenService.generateRefreshToken(anyString(), anyString(), any(Instant.class), anyLong()))
                    .thenReturn("new-refresh.jwt");
            when(cookieEncryptor.encrypt("new-refresh.jwt")).thenReturn("encrypted-new");

            orchestrator.refresh(encryptedCookie, ipAddress);

            // Verify: session.lastActiveAt and session.rotatedAt were updated to near 'now'
            // The rotation and activity time are written with one targeted update (not the whole session back)
            verify(sessionStore).recordRotation(eq(sessionId), any(Instant.class), anyLong(),
                    argThat((Instant now) -> now != null && now.toEpochMilli() > beforeTest.toEpochMilli() - 1000));
        }
    }

    /**
     * Tests for reuse detection: when an old token version is presented,
     * the session is revoked and an event is published.
     */
    @Nested
    @DisplayName("AuthOrchestrator.refresh() — Reuse Detection (Theft)")
    class ReuseDetectionFlow extends RefreshTestBase {

        @Test
        @DisplayName("Reuse detected (old version) → session revoked, event published")
        void reuseDetectedRevokesSession() {
            String encryptedCookie = "encrypted-old-token";
            String rawRefreshJwt = "old.refresh.jwt";
            when(cookieEncryptor.decrypt(encryptedCookie)).thenReturn(rawRefreshJwt);

            // Token claims show version 0 (old)
            Map<String, Object> claims = buildRefreshTokenClaims(0);
            when(tokenService.validateRefreshToken(rawRefreshJwt)).thenReturn(claims);

            AuthSessionModel session = buildValidSession();
            when(sessionStore.findById(sessionId)).thenReturn(Optional.of(session));

            // Reuse detector returns false: version 0 is stale, token already rotated
            when(reuseDetector.tryAdvance(sessionId, 0)).thenReturn(false);

            BaseUser user = buildValidUser();
            when(userStore.findById(userId)).thenReturn(Optional.of(user));

            // Execute
            AuthOrchestrator.RefreshResult result = orchestrator.refresh(encryptedCookie, ipAddress);

            // Verify: refresh is rejected
            assertThat(result.success()).isFalse();
            assertThat(result.error()).contains("already used");
            assertThat(result.accessToken()).isNull();
            assertThat(result.encryptedCookie()).isNull();

            // Verify: session was revoked
            verify(sessionStore).revokeById(sessionId);

            // Verify: reuse detector state was forgotten
            verify(reuseDetector).forget(sessionId);

            // Verify: REFRESH_TOKEN_REUSE_DETECTED event was published
            verify(eventPublisher).publish(argThat(event ->
                    event.type() == EventType.REFRESH_TOKEN_REUSE_DETECTED
                    && event.userId().equals(userId)));

            // Verify: no new tokens were issued
            verify(tokenService, never()).generateAccessToken(anyString(), anyString(), anyString(),
                    any(List.class), any(Map.class));
        }

        @Test
        @DisplayName("Reuse: reuseDetector.tryAdvance called with correct arguments")
        void reuseDetectorCalledWithCorrectVersion() {
            String encryptedCookie = "encrypted";
            when(cookieEncryptor.decrypt(encryptedCookie)).thenReturn("raw.jwt");

            Map<String, Object> claims = buildRefreshTokenClaims(42);  // version 42
            when(tokenService.validateRefreshToken("raw.jwt")).thenReturn(claims);

            AuthSessionModel session = buildValidSession();
            when(sessionStore.findById(sessionId)).thenReturn(Optional.of(session));

            when(reuseDetector.tryAdvance(sessionId, 42)).thenReturn(true);

            BaseUser user = buildValidUser();
            when(userStore.findById(userId)).thenReturn(Optional.of(user));

            when(tokenService.generateAccessToken(anyString(), anyString(), anyString(),
                    any(List.class), any(Map.class))).thenReturn("access");
            when(tokenService.generateRefreshToken(eq(userId), eq(sessionId), any(Instant.class), anyLong()))
                    .thenReturn("new-refresh.jwt");
            when(cookieEncryptor.encrypt("new-refresh.jwt")).thenReturn("encrypted-new");

            orchestrator.refresh(encryptedCookie, ipAddress);

            // Verify: reuseDetector.tryAdvance was called with version 42
            verify(reuseDetector).tryAdvance(sessionId, 42);
        }
    }

    /**
     * Tests for validation errors: invalid cookie, expired token, missing session, etc.
     */
    /**
     * The grace window (#10): a token replaced a moment ago is a concurrent or retried refresh, decided by the server.
     */
    @Nested
    @DisplayName("Refresh grace window")
    class GraceWindowFlow extends RefreshTestBase {

        private void presentVersionZero() {
            when(cookieEncryptor.decrypt("cookie")).thenReturn("raw.jwt");
            when(tokenService.validateRefreshToken("raw.jwt")).thenReturn(buildRefreshTokenClaims(0));
            when(sessionStore.findById(sessionId)).thenReturn(Optional.of(buildValidSession()));
            when(userStore.findById(userId)).thenReturn(Optional.of(buildValidUser()));
            when(tokenService.generateAccessToken(anyString(), anyString(), anyString(), any(List.class), any(Map.class)))
                    .thenReturn("access");
            when(tokenService.generateRefreshToken(eq(userId), eq(sessionId), any(Instant.class), anyLong()))
                    .thenReturn("refresh.jwt");
            when(cookieEncryptor.encrypt("refresh.jwt")).thenReturn("new-cookie");
            when(reuseDetector.tryAdvance(sessionId, 0)).thenReturn(false);
        }

        @Test
        @DisplayName("Replaced within the window: a token at the current version, session kept, no reuse alert")
        void aRefreshWithinTheWindowSucceedsWithoutRevoking() {
            presentVersionZero();
            when(reuseDetector.isRecentlySuperseded(sessionId, 0)).thenReturn(true);

            AuthOrchestrator.RefreshResult result = orchestrator.refresh("cookie", ipAddress);

            assertThat(result.success()).isTrue();
            assertThat(result.encryptedCookie()).isEqualTo("new-cookie");
            // the same version the concurrent refresh was given, so the version is not moved twice
            verify(tokenService).generateRefreshToken(eq(userId), eq(sessionId), any(Instant.class), eq(1L));
            verify(sessionStore).recordRotation(eq(sessionId), any(Instant.class), anyLong(), any(Instant.class));
            verify(sessionStore, never()).revokeById(anyString());
            verify(reuseDetector, never()).forget(anyString());
            verify(eventPublisher, never()).publish(argThat(e -> e.type() == EventType.REFRESH_TOKEN_REUSE_DETECTED));
        }

        @Test
        @DisplayName("Replaced outside the window: still reuse, session revoked and alert sent")
        void aRefreshOutsideTheWindowIsStillReuse() {
            presentVersionZero();
            when(reuseDetector.isRecentlySuperseded(sessionId, 0)).thenReturn(false);

            AuthOrchestrator.RefreshResult result = orchestrator.refresh("cookie", ipAddress);

            assertThat(result.success()).isFalse();
            verify(sessionStore).revokeById(sessionId);
            verify(eventPublisher).publish(argThat(e -> e.type() == EventType.REFRESH_TOKEN_REUSE_DETECTED));
            verify(tokenService, never()).generateRefreshToken(anyString(), anyString(), any(Instant.class), anyLong());
        }

        @Test
        @DisplayName("A current token never asks about the window")
        void aCurrentTokenSkipsTheGraceCheck() {
            presentVersionZero();
            when(reuseDetector.tryAdvance(sessionId, 0)).thenReturn(true);

            assertThat(orchestrator.refresh("cookie", ipAddress).success()).isTrue();
            verify(reuseDetector, never()).isRecentlySuperseded(anyString(), anyLong());
        }
    }

    @Nested
    @DisplayName("AuthOrchestrator.refresh() — Validation Errors")
    class ValidationErrorFlow extends RefreshTestBase {

        @Test
        @DisplayName("Invalid/tampered cookie → decryption fails, refresh rejected")
        void invalidCookieRejected() {
            String encryptedCookie = "tampered-cookie";
            when(cookieEncryptor.decrypt(encryptedCookie))
                    .thenThrow(new RuntimeException("Decryption failed"));

            AuthOrchestrator.RefreshResult result = orchestrator.refresh(encryptedCookie, ipAddress);

            assertThat(result.success()).isFalse();
            assertThat(result.error()).contains("Invalid or tampered");
            assertThat(result.accessToken()).isNull();
        }

        @Test
        @DisplayName("Expired refresh token → validation fails, refresh rejected")
        void expiredRefreshTokenRejected() {
            String encryptedCookie = "encrypted";
            String rawJwt = "expired.jwt";
            when(cookieEncryptor.decrypt(encryptedCookie)).thenReturn(rawJwt);

            when(tokenService.validateRefreshToken(rawJwt))
                    .thenThrow(new JwtException("Refresh token expired"));

            AuthOrchestrator.RefreshResult result = orchestrator.refresh(encryptedCookie, ipAddress);

            assertThat(result.success()).isFalse();
            assertThat(result.error()).contains("expired or invalid");
            assertThat(result.accessToken()).isNull();
        }

        @Test
        @DisplayName("Token missing jti (sessionId) claim → refresh rejected")
        void missingJtiClaimRejected() {
            String encryptedCookie = "encrypted";
            when(cookieEncryptor.decrypt(encryptedCookie)).thenReturn("raw.jwt");

            Map<String, Object> claims = new HashMap<>();
            claims.put("sub", userId);  // has sub but NOT jti
            when(tokenService.validateRefreshToken("raw.jwt")).thenReturn(claims);

            AuthOrchestrator.RefreshResult result = orchestrator.refresh(encryptedCookie, ipAddress);

            assertThat(result.success()).isFalse();
            assertThat(result.error()).contains("missing required claims");
        }

        @Test
        @DisplayName("Session not found → refresh rejected")
        void sessionNotFoundRejected() {
            String encryptedCookie = "encrypted";
            when(cookieEncryptor.decrypt(encryptedCookie)).thenReturn("raw.jwt");

            Map<String, Object> claims = buildRefreshTokenClaims(0);
            when(tokenService.validateRefreshToken("raw.jwt")).thenReturn(claims);

            // Session not in store
            when(sessionStore.findById(sessionId)).thenReturn(Optional.empty());

            AuthOrchestrator.RefreshResult result = orchestrator.refresh(encryptedCookie, ipAddress);

            assertThat(result.success()).isFalse();
            assertThat(result.error()).contains("Session not found");
        }

        @Test
        @DisplayName("Session revoked → refresh rejected")
        void revokedSessionRejected() {
            String encryptedCookie = "encrypted";
            when(cookieEncryptor.decrypt(encryptedCookie)).thenReturn("raw.jwt");

            Map<String, Object> claims = buildRefreshTokenClaims(0);
            when(tokenService.validateRefreshToken("raw.jwt")).thenReturn(claims);

            AuthSessionModel session = buildValidSession();
            session.setRevoked(true);  // Revoked
            when(sessionStore.findById(sessionId)).thenReturn(Optional.of(session));

            AuthOrchestrator.RefreshResult result = orchestrator.refresh(encryptedCookie, ipAddress);

            assertThat(result.success()).isFalse();
            assertThat(result.error()).contains("revoked or expired");
        }

        @Test
        @DisplayName("User not found or inactive → refresh rejected")
        void inactiveUserRejected() {
            String encryptedCookie = "encrypted";
            when(cookieEncryptor.decrypt(encryptedCookie)).thenReturn("raw.jwt");

            Map<String, Object> claims = buildRefreshTokenClaims(0);
            when(tokenService.validateRefreshToken("raw.jwt")).thenReturn(claims);

            AuthSessionModel session = buildValidSession();
            when(sessionStore.findById(sessionId)).thenReturn(Optional.of(session));

            when(reuseDetector.tryAdvance(sessionId, 0)).thenReturn(true);

            // User not found
            when(userStore.findById(userId)).thenReturn(Optional.empty());

            AuthOrchestrator.RefreshResult result = orchestrator.refresh(encryptedCookie, ipAddress);

            assertThat(result.success()).isFalse();
            assertThat(result.error()).contains("not found or inactive");
        }
    }

    /**
     * Tests for baseline concurrent-session cap (maxConcurrentSessions).
     * These test the checkLoginAllowed() method indirectly via verify() and verifyMfa().
     */
    @Nested
    @DisplayName("AuthOrchestrator — Baseline Concurrent-Session Cap")
    class ConcurrentSessionCapTest extends RefreshTestBase {

        @BeforeEach
        void setUpSessionCapTests() {
            // Override maxConcurrentSessions = 2 for these tests
            orchestrator = new AuthOrchestrator(
                    new ArrayList<>(),
                    mock(),
                    sessionStore,
                    tokenService,
                    cookieEncryptor,
                    userStore,
                    eventPublisher,
                    mock(AttemptTracker.class),
                    reuseDetector,
                    geoService,
                    subscriptionPort,
                    objectMapper,
                    false,  // subscriptionEnabled = false
                    false,  // subscriptionInJwt = false
                    authz,
                    3600000,
                    2  // maxConcurrentSessions = 2
            );

            when(tokenService.getAccessExpiryMs()).thenReturn(300_000L);
            when(tokenService.getRefreshExpiryMs()).thenReturn(604_800_000L);
            when(authz.effectiveRole(any())).thenReturn("USER");
            when(authz.effectivePermissions(any(), any())).thenReturn(new ArrayList<>());
            when(authz.globalRoles(any())).thenReturn(new ArrayList<>());
        }

        @Test
        @DisplayName("When sessions < maxConcurrent: login allowed")
        void loginAllowedUnderCap() {
            BaseUser user = buildValidUser();
            List<AuthSessionModel> sessions = new ArrayList<>();
            sessions.add(buildValidSession());  // 1 active session, max is 2
            when(sessionStore.findAllByUserId(userId)).thenReturn(sessions);

            // checkLoginAllowed() is called inside verify() — we'll call it indirectly
            // by calling the public issueTokens() which uses it, or we mock it.
            // Since checkLoginAllowed() is private, we test through a public call.
            // For now, let's test by mocking the session count.

            // Verify the session count check logic via the public method
            // (This is tested indirectly through issueTokens())
            String result = invokeCheckLoginAllowed(user);
            assertThat(result).isNull();  // Allowed
        }

        @Test
        @DisplayName("When sessions >= maxConcurrent: login blocked")
        void loginBlockedAtCap() {
            BaseUser user = buildValidUser();
            List<AuthSessionModel> sessions = new ArrayList<>();
            sessions.add(buildValidSession());
            sessions.add(buildValidSession());  // 2 active sessions, max is 2
            when(sessionStore.findAllByUserId(userId)).thenReturn(sessions);

            String result = invokeCheckLoginAllowed(user);
            assertThat(result).isNotNull();  // Blocked
            assertThat(result).contains("Maximum number of active sessions");
        }

        @Test
        @DisplayName("When maxConcurrentSessions = 0: unlimited (no cap)")
        void unlimitedWhenMaxIsZero() {
            AuthOrchestrator unlimitedOrch = new AuthOrchestrator(
                    new ArrayList<>(), mock(), sessionStore,
                    tokenService, cookieEncryptor, userStore, eventPublisher,
                    mock(AttemptTracker.class), reuseDetector, geoService,
                    subscriptionPort, objectMapper, false, false, authz,
                    3600000, 0  // maxConcurrentSessions = 0 (unlimited)
            );

            when(tokenService.getAccessExpiryMs()).thenReturn(300_000L);
            when(tokenService.getRefreshExpiryMs()).thenReturn(604_800_000L);
            when(authz.effectiveRole(any())).thenReturn("USER");
            when(authz.effectivePermissions(any(), any())).thenReturn(new ArrayList<>());
            when(authz.globalRoles(any())).thenReturn(new ArrayList<>());

            BaseUser user = buildValidUser();
            List<AuthSessionModel> sessions = new ArrayList<>();
            // Many sessions, but cap is 0 (unlimited)
            for (int i = 0; i < 100; i++) {
                AuthSessionModel s = buildValidSession();
                s.setId("session-" + i);
                sessions.add(s);
            }
            when(sessionStore.findAllByUserId(userId)).thenReturn(sessions);

            String result = invokeCheckLoginAllowedWithOrchestrator(user, unlimitedOrch);
            assertThat(result).isNull();  // Not blocked
        }

        @Test
        @DisplayName("Concurrent-session cap is baseline: applies even when subscription disabled")
        void baselineCapsApplyIndependentOfSubscription() {
            // subscriptionEnabled = false, but maxConcurrentSessions = 2 still applies
            BaseUser user = buildValidUser();
            List<AuthSessionModel> sessions = new ArrayList<>();
            sessions.add(buildValidSession());
            sessions.add(buildValidSession());  // 2 sessions, at cap
            when(sessionStore.findAllByUserId(userId)).thenReturn(sessions);

            String result = invokeCheckLoginAllowed(user);
            assertThat(result).isNotNull();  // Still blocked
            assertThat(result).contains("Maximum number of active sessions (2)");
        }

        /**
         * Helper to invoke the private checkLoginAllowed() method via reflection.
         * Returns null if login is allowed, or the error message if blocked.
         */
        private String invokeCheckLoginAllowed(BaseUser user) {
            return invokeCheckLoginAllowedWithOrchestrator(user, orchestrator);
        }

        private String invokeCheckLoginAllowedWithOrchestrator(BaseUser user, AuthOrchestrator orch) {
            try {
                java.lang.reflect.Method method = AuthOrchestrator.class.getDeclaredMethod(
                        "checkLoginAllowed", BaseUser.class, String.class, String.class);
                method.setAccessible(true);
                return (String) method.invoke(orch, user, "PASSWORD", ipAddress);
            } catch (Exception e) {
                throw new RuntimeException("Failed to invoke checkLoginAllowed via reflection", e);
            }
        }
    }
}
