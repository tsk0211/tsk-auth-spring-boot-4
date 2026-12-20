package dev.tsk.auth.autoconfigure.orchestrator;

import dev.tsk.auth.autoconfigure.authz.AuthorizationResolver;
import dev.tsk.auth.core.id.IdAssigner;
import dev.tsk.auth.core.model.AuthSessionModel;
import dev.tsk.auth.core.model.AuthTokenPair;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.SubscriptionInfo;
import dev.tsk.auth.core.notify.NewDeviceAlerts;
import dev.tsk.auth.core.port.CookieEncryptor;
import dev.tsk.auth.core.port.SessionStore;
import dev.tsk.auth.core.port.SubscriptionPort;
import dev.tsk.auth.core.port.TokenService;

import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Ends a successful login: creates the session row and mints the access token and the encrypted refresh cookie. */
final class TokenIssuer {

    private static final org.slf4j.Logger log = org.slf4j.LoggerFactory.getLogger(AuthOrchestrator.class);

    /** A minted access token with the role and permissions written into it. */
    record AccessToken(String token, String role, List<String> permissions) {}

    /** Subscription settings for the token claim. */
    record SubscriptionSettings(SubscriptionPort port, boolean enabled, boolean inJwt) {
        boolean claimWanted() { return enabled && inJwt; }
    }

    private final SessionStore sessionStore;
    private final TokenService tokenService;
    private final CookieEncryptor cookieEncryptor;
    private final AuthorizationResolver authz;
    private final SubscriptionSettings subscription;
    /** Refresh TTL for a login that did NOT check "remember me" — tsk.auth.jwt.refresh-expiry-short-ms
     *  (default 4h). The "remembered" case stays tokenService.getRefreshExpiryMs() (tsk.auth.jwt.refresh-expiry-ms,
     *  default 7d) — both configurable, neither hardcoded here. */
    private final long shortRefreshExpiryMs;
    /** Optional — null when new-device alerts are switched off. */
    private final NewDeviceAlerts newDeviceAlerts;
    private final SessionGeoTagger geoTagger;
    private IdAssigner ids = IdAssigner.withDefaults();

    @SuppressWarnings("java:S107") // one collaborator each; grouping them further would hide what a session needs
    TokenIssuer(SessionStore sessionStore, TokenService tokenService, CookieEncryptor cookieEncryptor,
                AuthorizationResolver authz, SubscriptionSettings subscription, long shortRefreshExpiryMs,
                NewDeviceAlerts newDeviceAlerts, SessionGeoTagger geoTagger) {
        this.sessionStore = sessionStore;
        this.tokenService = tokenService;
        this.cookieEncryptor = cookieEncryptor;
        this.authz = authz;
        this.subscription = subscription;
        this.shortRefreshExpiryMs = shortRefreshExpiryMs;
        this.newDeviceAlerts = newDeviceAlerts;
        this.geoTagger = geoTagger;
    }

    void setIds(IdAssigner ids) { this.ids = ids; }

    /** The claims every access token carries for a session. */
    static Map<String, Object> baseClaims(String sessionId, BaseUser user) {
        Map<String, Object> extra = new HashMap<>();
        extra.put("sid", sessionId);
        // Re-read from the user each time, so a verification completed since login shows up within one
        // access-token lifetime without a second lookup per request.
        extra.put("email_verified", user.isEmailVerified());
        extra.put("phone_number_verified", user.isPhoneVerified());
        return extra;
    }

    /** Adds the user's effective role, permissions and global roles, and signs the access token. */
    AccessToken mintAccess(BaseUser user, Map<String, Object> extra) {
        String effectiveRole = authz.effectiveRole(user);
        List<String> effectivePermissions = authz.effectivePermissions(user, effectiveRole);
        extra.put("roles", authz.globalRoles(user));
        String token = tokenService.generateAccessToken(
                user.getId(), user.getEmail(), effectiveRole, effectivePermissions, extra);
        return new AccessToken(token, effectiveRole, effectivePermissions);
    }

    AuthTokenPair issue(BaseUser user, String ipAddress, String deviceInfo, boolean rememberMe) {
        AuthSessionModel session = new AuthSessionModel();
        ids.assign(session);
        String sessionId = session.getId();

        long refreshTtlMs = rememberMe ? tokenService.getRefreshExpiryMs() : shortRefreshExpiryMs;

        // Read BEFORE saving this login's session, otherwise every device would match itself.
        List<AuthSessionModel> historyBefore = null;
        if (newDeviceAlerts != null) {
            try {
                historyBefore = sessionStore.findAllByUserId(user.getId());
            } catch (Exception e) {
                log.warn("[tsk-auth] Could not read session history for new-device check, user {}: {}",
                        user.getId(), e.getMessage());
            }
        }

        session.setUserId(user.getId());
        Instant expiresAt = Instant.now().plusMillis(refreshTtlMs);
        session.setExpiresAt(expiresAt);
        session.setRefreshTtlMs(refreshTtlMs);
        session.setCreatedAt(Instant.now());
        session.setLastActiveAt(Instant.now());
        session.setIpAddress(ipAddress);
        session.setDeviceInfo(deviceInfo);
        sessionStore.create(session);

        Map<String, Object> extra = baseClaims(sessionId, user);
        // Subscription claim (optional — enabled via tsk.auth.subscription.include-in-jwt)
        if (subscription.claimWanted() && subscription.port() != null) {
            try {
                SubscriptionInfo sub = subscription.port().getForUser(user.getId());
                extra.put("subscription", SubscriptionClaim.of(sub));
            } catch (Exception e) {
                log.warn("[tsk-auth] Subscription claim fetch failed for user {}: {}", user.getId(), e.getMessage());
            }
        }

        AccessToken access = mintAccess(user, extra);
        String refreshToken = tokenService.generateRefreshToken(user.getId(), sessionId, expiresAt, 0);
        // Encrypt before storing in the cookie — refresh() always calls decrypt()
        String encryptedCookie = cookieEncryptor.encrypt(refreshToken);

        if (newDeviceAlerts != null) {
            newDeviceAlerts.onLogin(user.getId(), "local", ipAddress, deviceInfo, historyBefore);
        }
        geoTagger.tagLater(sessionId, ipAddress);

        return new AuthTokenPair(
                access.token(),
                encryptedCookie,   // AES-GCM encrypted — stored directly in the _rf cookie
                tokenService.getAccessExpiryMs(),
                refreshTtlMs,
                user.getId(),
                user.getEmail(),
                user.getUsername(),
                access.role(),
                access.permissions(),
                sessionId
        );
    }
}
