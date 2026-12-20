package dev.tsk.auth.autoconfigure.orchestrator;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.autoconfigure.authz.AuthorizationResolver;
import dev.tsk.auth.core.id.IdAssigner;
import dev.tsk.auth.core.mfa.FactorService;
import dev.tsk.auth.core.model.AuthState;
import dev.tsk.auth.core.model.AuthStepResult;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.notify.NewDeviceAlerts;
import dev.tsk.auth.core.port.AttemptTracker;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthStateStore;
import dev.tsk.auth.core.port.CookieEncryptor;
import dev.tsk.auth.core.port.IpGeolocationService;
import dev.tsk.auth.core.port.LoginPolicy;
import dev.tsk.auth.core.lock.AccountLock;
import dev.tsk.auth.core.lock.AccountUnlock;
import dev.tsk.auth.core.port.RateLimiter;
import dev.tsk.auth.core.port.RefreshTokenReuseDetector;
import dev.tsk.auth.core.port.SessionStore;
import dev.tsk.auth.core.port.SubscriptionPort;
import dev.tsk.auth.core.port.TokenService;
import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.core.provider.AuthProvider;
import dev.tsk.auth.core.provider.PasskeyLoginProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Collectors;

/**
 * Routes authentication requests to the correct provider: login (identify, first and second factor), token refresh,
 * logout and the device list. The public methods here are the API and the transaction boundary; each step's work
 * lives in a package-private collaborator ({@link PrimaryLogin}, {@link MfaFlow}, {@link TokenRefresher},
 * {@link TokenIssuer}, {@link LoginRules}, {@link LoginGuard}).
 */
public class AuthOrchestrator implements LoginPolicy {

    private final AuthStateStore authStateStore;
    private final DeviceSessions devices;
    private final LoginGuard guard;
    private final LoginRules rules;
    private final TokenIssuer tokens;
    private final MfaFlow mfa;
    private final PrimaryLogin primary;
    private final PasskeyLogin passkeys;
    private final TokenRefresher refresher;

    @SuppressWarnings("java:S107") // public constructor kept as it was, so existing callers still compile
    public AuthOrchestrator(
            List<AuthProvider> authProviders, AuthStateStore authStateStore, SessionStore sessionStore,
            TokenService tokenService, CookieEncryptor cookieEncryptor, UserStore userStore,
            AuthEventPublisher eventPublisher, AttemptTracker attemptTracker, RefreshTokenReuseDetector reuseDetector,
            IpGeolocationService geoService, SubscriptionPort subscriptionPort, ObjectMapper objectMapper,
            boolean subscriptionEnabled, boolean subscriptionInJwt, AuthorizationResolver authz,
            long shortRefreshExpiryMs, int maxConcurrentSessions) {
        this(authProviders, authStateStore, sessionStore, tokenService, cookieEncryptor, userStore,
                eventPublisher, attemptTracker, reuseDetector, geoService, subscriptionPort, objectMapper,
                subscriptionEnabled, subscriptionInJwt, authz, shortRefreshExpiryMs, maxConcurrentSessions, null);
    }

    /**
     * @param geoService       null if geolocation is disabled
     * @param subscriptionPort null if the subscription module is disabled
     * @param shortRefreshExpiryMs refresh lifetime for a login without "remember me" (tsk.auth.jwt.refresh-expiry-short-ms)
     * @param maxConcurrentSessions baseline session cap, enforced with or without subscriptions; 0 = unlimited
     * @param newDeviceAlerts  null when new-device alerts are switched off
     */
    @SuppressWarnings("java:S107") // public constructor kept as it was, so existing callers still compile
    public AuthOrchestrator(
            List<AuthProvider> authProviders, AuthStateStore authStateStore, SessionStore sessionStore,
            TokenService tokenService, CookieEncryptor cookieEncryptor, UserStore userStore,
            AuthEventPublisher eventPublisher, AttemptTracker attemptTracker, RefreshTokenReuseDetector reuseDetector,
            IpGeolocationService geoService, SubscriptionPort subscriptionPort, ObjectMapper objectMapper,
            boolean subscriptionEnabled, boolean subscriptionInJwt, AuthorizationResolver authz,
            long shortRefreshExpiryMs, int maxConcurrentSessions, NewDeviceAlerts newDeviceAlerts) {
        this(authProviders, authStateStore, sessionStore, tokenService, cookieEncryptor, userStore,
                eventPublisher, attemptTracker, reuseDetector, geoService, subscriptionPort, objectMapper,
                subscriptionEnabled, subscriptionInJwt, authz, shortRefreshExpiryMs, maxConcurrentSessions,
                newDeviceAlerts, new BCryptPasswordEncoder(12));
    }

    /** @param passwordEncoder the shared encoder; the decoy check for unknown accounts costs what a real check costs */
    @SuppressWarnings("java:S107") // every collaborator of a login, as the bean is wired
    public AuthOrchestrator(
            List<AuthProvider> authProviders, AuthStateStore authStateStore, SessionStore sessionStore,
            TokenService tokenService, CookieEncryptor cookieEncryptor, UserStore userStore,
            AuthEventPublisher eventPublisher, AttemptTracker attemptTracker, RefreshTokenReuseDetector reuseDetector,
            IpGeolocationService geoService, SubscriptionPort subscriptionPort, ObjectMapper objectMapper,
            boolean subscriptionEnabled, boolean subscriptionInJwt, AuthorizationResolver authz,
            long shortRefreshExpiryMs, int maxConcurrentSessions, NewDeviceAlerts newDeviceAlerts,
            PasswordEncoder passwordEncoder) {
        Map<String, AuthProvider> providers = authProviders.stream()
                .collect(Collectors.toMap(AuthProvider::type, p -> p));
        TokenIssuer.SubscriptionSettings subscription =
                new TokenIssuer.SubscriptionSettings(subscriptionPort, subscriptionEnabled, subscriptionInJwt);
        this.authStateStore = authStateStore;
        AfterCommitEvents events = new AfterCommitEvents(eventPublisher);
        this.devices = new DeviceSessions(sessionStore, events);
        this.guard = new LoginGuard(attemptTracker, sessionStore);
        this.rules = new LoginRules(subscriptionPort, subscriptionEnabled, sessionStore, events, maxConcurrentSessions);
        this.tokens = new TokenIssuer(sessionStore, tokenService, cookieEncryptor, authz, subscription,
                shortRefreshExpiryMs, newDeviceAlerts, new SessionGeoTagger(geoService, sessionStore, objectMapper));
        this.mfa = new MfaFlow(authStateStore, userStore, guard, rules, tokens, events);
        this.passkeys = new PasskeyLogin(authStateStore, userStore, guard, rules, tokens, events);
        this.primary = new PrimaryLogin(providers, authStateStore, userStore, guard, rules, mfa, tokens, events,
                passkeys, passwordEncoder);
        this.refresher = new TokenRefresher(cookieEncryptor, tokenService, sessionStore, userStore, reuseDetector,
                subscription, tokens, events);
    }

    /** Shared id assigner; Spring replaces the default with the configured bean. */
    @Autowired(required = false)
    public void setIds(IdAssigner ids) {
        primary.setIds(ids);
        passkeys.setIds(ids);
        tokens.setIds(ids);
    }

    /** Second factors; without one, a user flagged for MFA cannot log in. */
    @Autowired(required = false)
    public void setFactorService(FactorService factorService) { mfa.setFactorService(factorService); }

    /** Sign-in with a passkey alone; null unless {@code tsk.auth.providers.mfa.webauthn.passkey-login.enabled=true}. */
    @Autowired(required = false)
    public void setPasskeyLoginProvider(PasskeyLoginProvider passkeys) { this.passkeys.setProvider(passkeys); }

    /** A started passkey sign-in: the login id and the options for {@code navigator.credentials.get}. */
    public record PasskeyLoginStart(String loginId, Map<String, Object> challenge) { }

    /** Starts a sign-in with no username. Empty when passkey sign-in is not enabled. */
    public Optional<PasskeyLoginStart> startPasskeyLogin() { return passkeys.start(); }

    /** Per-account failure limit (Session#accountMaxFailures). Null limiter = off; null lock = new devices only. */
    public void setAccountThrottle(RateLimiter limiter, int maxFailures, Duration window,
                                   AccountLock lock, AccountUnlock unlock) {
        guard.setAccountThrottle(limiter, maxFailures, window);
        guard.setAccountLock(lock, unlock);
    }

    // ── Identify → Verify → MFA ──────────────────────────────────────────────────

    /** Starts a login. Looks the same whether or not the account exists. */
    public AuthStepResult identify(String identifier, String preferredType) {
        return primary.identify(identifier, preferredType);
    }

    /**
     * @param authType    ignored: the method was fixed when the login started (C-4)
     * @param deviceInfo  raw User-Agent string from the request — stored on the session row
     *                    so the "Your devices" list shows what browser/OS was used.
     * @param rememberMe  chosen on the login form at this same step — persisted onto the state
     *                    so it survives an intervening MFA step.
     */
    @Transactional
    public Object verify(String stateId, String authType, String credential,
                         String ipAddress, String deviceInfo, boolean rememberMe) {
        return primary.verify(stateId, credential, ipAddress, deviceInfo, rememberMe);
    }

    /**
     * Challenges a specific factor of the user mid-login (to switch from the default factor to, say, the
     * email code). Only valid once primary auth is verified; the factor must be the user's own and active.
     */
    public AuthStepResult challengeMfa(String stateId, String factorId) {
        return mfa.challenge(stateId, factorId);
    }

    @Transactional
    public Object verifyMfa(String stateId, String mfaType, String code) {
        return mfa.verify(stateId, mfaType, null, code);
    }

    /**
     * @param mfaType  optional: limit the check to factors of this type
     * @param factorId optional: limit the check to this one factor
     *                 (with neither, every active factor and the backup codes are tried)
     */
    @Transactional
    public Object verifyMfa(String stateId, String mfaType, String factorId, String code) {
        return mfa.verify(stateId, mfaType, factorId, code);
    }

    /**
     * One entry point for every step of a login: the login's own state decides whether {@code value} is the first
     * (primary) factor or the second, so the client does not have to track the step.
     *
     * @param type     for the second step, narrows which factors are tried; ignored for the first step
     * @param factorId for the second step, narrows to one factor
     */
    @Transactional
    public Object submitFactor(String loginId, String type, String factorId, String value,
                               String ipAddress, String deviceInfo, boolean rememberMe) {
        Optional<AuthState> stateOpt = authStateStore.get(loginId);
        if (stateOpt.isEmpty() || stateOpt.get().isExpired()) return AuthStepResult.gone();
        if (AuthState.Step.MFA_PENDING.equals(stateOpt.get().getStep())) {
            return mfa.verify(loginId, type, factorId, value);
        }
        return primary.verify(loginId, value, ipAddress, deviceInfo, rememberMe);
    }

    /**
     * Where a login stands, for a client that polls: PENDING, MFA_REQUIRED or GONE. Says nothing about whether an
     * account exists: a decoy login reads exactly like a real one.
     */
    public AuthStepResult loginStatus(String loginId) {
        Optional<AuthState> stateOpt = authStateStore.get(loginId);
        if (stateOpt.isEmpty() || stateOpt.get().isExpired()) return AuthStepResult.gone();
        AuthState state = stateOpt.get();
        if (AuthState.Step.MFA_PENDING.equals(state.getStep())) {
            return mfa.status(loginId, state);
        }
        return AuthStepResult.pending(loginId, state.getPrimaryType());
    }

    /** The same rules a password login meets, for the social-login flow (see {@link LoginPolicy}). */
    @Override
    public String blockedReason(BaseUser user, String source, String ipAddress) {
        return checkLoginAllowed(user, source, ipAddress);
    }

    private String checkLoginAllowed(BaseUser user, String eventSource, String ipAddress) {
        return rules.blockedReason(user, eventSource, ipAddress);
    }

    /** Refreshes an access token from the encrypted _rf cookie; rotates the refresh token, a replay revokes the session. */
    @Transactional
    public RefreshResult refresh(String encryptedCookieValue, String ipAddress) {
        return refresher.refresh(encryptedCookieValue, ipAddress, null);
    }

    /** As {@link #refresh(String, String)}; the path's session id (null skips the check) must own the cookie. */
    @Transactional
    public RefreshResult refresh(String encryptedCookieValue, String ipAddress, String expectedSessionId) {
        return refresher.refresh(encryptedCookieValue, ipAddress, expectedSessionId);
    }

    /** Result of a token refresh operation. */
    // error is null on success; encryptedCookie is non-null only when the refresh token was rotated
    public record RefreshResult(boolean success, String error, String accessToken, String encryptedCookie,
                                long expiresInMs, long refreshExpiresInMs, String sessionId) {
        public static RefreshResult ok(String accessToken, String encryptedCookie,
                                       long expiresInMs, long refreshExpiresInMs, String sessionId) {
            return new RefreshResult(true, null, accessToken, encryptedCookie, expiresInMs,
                    refreshExpiresInMs, sessionId);
        }
        public static RefreshResult invalid(String error) {
            return new RefreshResult(false, error, null, null, 0, 0, null);
        }
        /** The session in the path is not the one the cookie belongs to. */
        public static RefreshResult mismatch() {
            return new RefreshResult(false, MISMATCH_ERROR, null, null, 0, 0, null);
        }
        public static final String MISMATCH_ERROR = "The session does not match the refresh cookie";

        public boolean isMismatch() { return !success && MISMATCH_ERROR.equals(error); }
    }

    /** Logout: revoke all sessions for the user. */
    @Transactional
    public void logoutAll(String userId) { devices.logoutAll(userId); }

    /** Single-device logout. @throws SecurityException when the session belongs to another user */
    @Transactional
    public boolean logoutSession(String sessionId, String requestingUserId) {
        return devices.logoutSession(sessionId, requestingUserId);
    }

    /** "Log out of other devices": currentSessionId comes from the "sid" claim in the caller's access token. */
    @Transactional
    public void logoutOtherSessions(String userId, String currentSessionId) {
        devices.logoutOthers(userId, currentSessionId);
    }

    /** The active sessions for a user (for the "Your devices" UI); currentSessionId marks the current device. */
    public List<SessionView> listSessions(String userId, String currentSessionId) {
        return devices.list(userId, currentSessionId);
    }

    /** Session data for the device list UI. */
    public record SessionView(
            String  sessionId,
            String  deviceInfo,      // raw User-Agent (for debugging / advanced display)
            String  deviceLabel,     // human-readable: "iPhone — Safari", "Windows 10/11 — Chrome"
            String  ipAddress,
            Instant loginAt,
            Instant lastActiveAt,
            boolean active,
            boolean current
    ) {}
}
