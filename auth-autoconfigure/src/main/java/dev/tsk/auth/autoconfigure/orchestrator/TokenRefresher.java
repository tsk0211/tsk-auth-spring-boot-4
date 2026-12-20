package dev.tsk.auth.autoconfigure.orchestrator;

import dev.tsk.auth.autoconfigure.orchestrator.AuthOrchestrator.RefreshResult;
import dev.tsk.auth.core.model.AuthSessionModel;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.SubscriptionInfo;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.core.port.CookieEncryptor;
import dev.tsk.auth.core.port.RefreshTokenReuseDetector;
import dev.tsk.auth.core.port.SessionStore;
import dev.tsk.auth.core.port.TokenService;
import dev.tsk.auth.core.port.UserStore;
import io.jsonwebtoken.JwtException;

import java.time.Instant;
import java.util.Map;
import java.util.Optional;

/** Swaps a refresh cookie for a new access token and a rotated refresh token, catching replayed refresh tokens. */
final class TokenRefresher {

    private static final org.slf4j.Logger log = org.slf4j.LoggerFactory.getLogger(AuthOrchestrator.class);
    private static final String REFRESH = "REFRESH";

    private final CookieEncryptor cookieEncryptor;
    private final TokenService tokenService;
    private final SessionStore sessionStore;
    private final UserStore userStore;
    private final RefreshTokenReuseDetector reuseDetector;
    private final TokenIssuer.SubscriptionSettings subscription;
    private final TokenIssuer tokens;
    private final AfterCommitEvents events;

    @SuppressWarnings("java:S107") // one collaborator each; grouping them further would hide what a refresh needs
    TokenRefresher(CookieEncryptor cookieEncryptor, TokenService tokenService, SessionStore sessionStore,
                   UserStore userStore, RefreshTokenReuseDetector reuseDetector,
                   TokenIssuer.SubscriptionSettings subscription, TokenIssuer tokens, AfterCommitEvents events) {
        this.cookieEncryptor = cookieEncryptor;
        this.tokenService = tokenService;
        this.sessionStore = sessionStore;
        this.userStore = userStore;
        this.reuseDetector = reuseDetector;
        this.subscription = subscription;
        this.tokens = tokens;
        this.events = events;
    }

    /** @param expectedSessionId the path id; null skips the check */
    RefreshResult refresh(String encryptedCookieValue, String ipAddress, String expectedSessionId) {
        // 1. Decrypt cookie → raw refresh JWT
        String rawRefreshJwt;
        try {
            rawRefreshJwt = cookieEncryptor.decrypt(encryptedCookieValue);
        } catch (Exception e) {
            return RefreshResult.invalid("Invalid or tampered refresh cookie");
        }

        // 2. Validate signature and extract claims
        Map<String, Object> claims;
        try {
            claims = tokenService.validateRefreshToken(rawRefreshJwt);
        } catch (JwtException e) {
            return RefreshResult.invalid("Refresh token expired or invalid");
        }

        String sessionId = (String) claims.get("jti");
        String userId    = (String) claims.get("sub");
        if (sessionId == null || userId == null) {
            return RefreshResult.invalid("Refresh token missing required claims");
        }
        if (expectedSessionId != null && !expectedSessionId.equals(sessionId)) {
            return RefreshResult.mismatch();
        }

        // 3. Load session — check revocation and expiry
        Optional<AuthSessionModel> sessionOpt = sessionStore.findById(sessionId);
        if (sessionOpt.isEmpty()) {
            return RefreshResult.invalid("Session not found");
        }
        AuthSessionModel session = sessionOpt.get();
        if (session.isInvalid()) {
            return RefreshResult.invalid("Session has been revoked or expired");
        }

        // 4. Load user
        BaseUser user = userStore.findById(userId).orElse(null);
        if (user == null || !user.isActive()) {
            return RefreshResult.invalid("User account not found or inactive");
        }

        // 4b. Subscription check at refresh — catches mid-session suspension/expiry.
        // H-3 fix: fetch once, reuse the result for the JWT claim below.
        SubscriptionInfo refreshSub = null;
        if (subscription.enabled() && subscription.port() != null) {
            refreshSub = subscription.port().getForUser(userId);
            if (refreshSub.isSuspended()) {
                sessionStore.revokeAllByUserId(userId);
                events.publishAfterCommit(AuthEvent.of(EventType.USER_SUSPENDED, userId,
                        REFRESH, ipAddress, null, false));
                return RefreshResult.invalid(LoginRules.SUSPENDED);
            }
            if (!refreshSub.isLoginAllowed()) {
                return RefreshResult.invalid("Subscription expired. Renew to continue.");
            }
        }

        // 4c. Reuse detection (after the user and subscription checks: a refresh that is refused for those reasons
        // issues no new token, so it must not move the version on, or the next honest try would look like a replay).
        Object tvClaim = claims.get("tv");
        long presentedVersion = (tvClaim instanceof Number n) ? n.longValue() : 0L;
        if (!isCurrentVersion(sessionId, presentedVersion)) {
            sessionStore.revokeById(sessionId);
            reuseDetector.forget(sessionId);
            log.warn("[tsk-auth] Refresh token reuse detected for session '{}' (user '{}') — " +
                    "session revoked", sessionId, userId);
            events.publishAfterCommit(AuthEvent.of(EventType.REFRESH_TOKEN_REUSE_DETECTED,
                    userId, REFRESH, ipAddress, null, false));
            return RefreshResult.invalid("Refresh token already used. Please log in again.");
        }

        // 5. Issue new access token (always) — include subscription claim when configured.
        // H-3 fix: reuse refreshSub fetched above — no second call to subscriptionPort.
        Map<String, Object> extraClaims = TokenIssuer.baseClaims(sessionId, user);
        if (subscription.claimWanted() && refreshSub != null) {
            try {
                extraClaims.put("subscription", SubscriptionClaim.of(refreshSub));
            } catch (Exception e) {
                log.warn("[tsk-auth] Subscription claim build failed during refresh for user {}: {}",
                        userId, e.getMessage());
            }
        }
        String newAccessToken = tokens.mintAccess(user, extraClaims).token();

        // 6. Rotate refresh token — every refresh mints a new one instead of only rotating near
        // expiry, which used to leave a long window where a stolen token stayed usable and undetectable.
        // Reuse this session's own "Remember me" lifetime class rather than always re-applying the configured
        // default — otherwise a non-remembered (4h) session would quietly become a 7-day one on its first silent
        // rotation. Sessions created before this field existed have no value stored; fall back to the default.
        long newRefreshTtlMs = session.getRefreshTtlMs() != null
                ? session.getRefreshTtlMs() : tokenService.getRefreshExpiryMs();
        Instant newExpiry = Instant.now().plusMillis(newRefreshTtlMs);
        String newRefreshJwt = tokenService.generateRefreshToken(userId, sessionId, newExpiry, presentedVersion + 1);

        // One conditional update of just what a refresh changes. Writing the whole session back (as this used to)
        // would undo a logout that landed after the session was loaded above.
        if (!sessionStore.recordRotation(sessionId, newExpiry, newRefreshTtlMs, Instant.now())) {
            return RefreshResult.invalid("Session has been revoked or expired");
        }
        String newEncryptedCookie = cookieEncryptor.encrypt(newRefreshJwt);

        events.publishAfterCommit(AuthEvent.of(EventType.TOKEN_REFRESH,
                userId, REFRESH, ipAddress, null, true));

        return RefreshResult.ok(newAccessToken, newEncryptedCookie, tokenService.getAccessExpiryMs(),
                newRefreshTtlMs, sessionId);
    }

    /**
     * Every refresh token is single-use. If the presented "tv" (token version) isn't the most recently issued one for
     * this session, the token was already superseded by a later rotation: someone is replaying an old refresh token,
     * and the whole session is treated as compromised.
     */
    private boolean isCurrentVersion(String sessionId, long presentedVersion) {
        if (reuseDetector.tryAdvance(sessionId, presentedVersion)) return true;
        if (reuseDetector.isRecentlySuperseded(sessionId, presentedVersion)) {
            // Grace window (#10): the token was replaced only moments ago, so this is a second tab refreshing at the same
            // time or a retry after a lost response, not a thief. Issue another token at the current version
            // (presentedVersion + 1, the same as the one just issued) without advancing, revoking or alerting. Decided
            // from server-side state only; an older version, or one past the window, is still reuse.
            log.info("[tsk-auth] Refresh token for session '{}' was replaced within the grace window — "
                    + "treated as a concurrent or retried refresh", sessionId);
            return true;
        }
        return false;
    }
}
