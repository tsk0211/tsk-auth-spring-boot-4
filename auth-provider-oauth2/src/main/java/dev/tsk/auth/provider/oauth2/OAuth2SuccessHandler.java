package dev.tsk.auth.provider.oauth2;

import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.core.authz.rbac.RolePermissionPort;
import dev.tsk.auth.core.authz.rebac.RelationshipPort;
import dev.tsk.auth.core.model.AuthSessionModel;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.core.port.AuthStateStore;
import dev.tsk.auth.core.port.CookieEncryptor;
import dev.tsk.auth.core.port.SessionStore;
import dev.tsk.auth.core.port.TokenService;
import dev.tsk.auth.core.port.UserStore;
import dev.tsk.auth.core.mfa.FactorService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Issues JWT tokens after successful OAuth2 login and redirects to the frontend.
 *
 * Flow: provider callback → CustomOAuth2UserService → here → frontend /auth/callback
 * If the user has MFA enabled, tokens are withheld and the browser is redirected to
 * frontend /auth/mfa?stateId=...&mfaType=... instead — the same {@code AuthState} shape
 * and {@code POST /sessions/{loginId}/factors} endpoint the credential-login flow already uses finishes
 * the login from there. Without this, OAuth2 login would silently bypass a user's second
 * factor entirely.
 *
 * The access token is passed as a URL parameter (short-lived, acceptable).
 * The refresh token is set as an HttpOnly cookie.
 *
 * H-3 fix: loads the full user from UserStore so roles and permissions are included in the JWT.
 * H-1 fix: publishes a LOGIN_SUCCESS event for audit/SIEM integration.
 * M-6 fix: SameSite set via header — Servlet Cookie API doesn't support SameSite directly.
 */
public class OAuth2SuccessHandler implements AuthenticationSuccessHandler {

    private static final Logger log = LoggerFactory.getLogger(OAuth2SuccessHandler.class);

    private final TokenService       tokenService;
    private final SessionStore       sessionStore;
    private final UserStore          userStore;
    private final CookieEncryptor    cookieEncryptor;
    private final AuthEventPublisher eventPublisher;
    private final ObjectMapper       objectMapper;
    private final RelationshipPort    relationshipPort;    // nullable
    private final RolePermissionPort  rolePermissionPort;  // nullable
    /** The second-factor step for users with MFA. */
    private final SocialLoginMfa      mfa;
    /** The refresh and session-id cookies, defined once for every login flow ({@code tsk.auth.cookie.*}). */
    private final dev.tsk.auth.core.util.AuthCookies cookies;
    /** Shared id assigner; Spring replaces the default with the configured bean. */
    private dev.tsk.auth.core.id.IdAssigner ids = dev.tsk.auth.core.id.IdAssigner.withDefaults();

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setIds(dev.tsk.auth.core.id.IdAssigner ids) { this.ids = ids; }

    private final String             redirectBaseUrl;

    /** Optional: the rules every login meets before it is given tokens (subscription, session cap). */
    private dev.tsk.auth.core.port.LoginPolicy loginPolicy;
    /** Optional: the proxy-aware client address (tsk.auth.client-ip.*); without it the direct connection is used. */
    private dev.tsk.auth.core.port.ClientIpResolver clientIpResolver;

    public void setLoginPolicy(dev.tsk.auth.core.port.LoginPolicy loginPolicy) { this.loginPolicy = loginPolicy; }
    public void setClientIpResolver(dev.tsk.auth.core.port.ClientIpResolver resolver) { this.clientIpResolver = resolver; }

    /** Optional — null when new-device alerts are switched off. */
    private final dev.tsk.auth.core.notify.NewDeviceAlerts newDeviceAlerts;

    /** Principal attributes the user services add: our user id, the provider this login came through, and whether it created the account. */
    public static final String ATTR_USER_ID  = "userId";
    public static final String ATTR_PROVIDER = "tskProvider";
    public static final String ATTR_NEW_USER = "tskNewUser";

    public OAuth2SuccessHandler(TokenService tokenService, SessionStore sessionStore,
                                UserStore userStore, CookieEncryptor cookieEncryptor,
                                AuthEventPublisher eventPublisher, ObjectMapper objectMapper,
                                RelationshipPort relationshipPort,
                                RolePermissionPort rolePermissionPort,
                                AuthStateStore authStateStore, FactorService factorService,
                                dev.tsk.auth.core.util.AuthCookies cookies, String redirectBaseUrl,
                                dev.tsk.auth.core.notify.NewDeviceAlerts newDeviceAlerts) {
        this.newDeviceAlerts = newDeviceAlerts;
        this.tokenService    = tokenService;
        this.sessionStore    = sessionStore;
        this.userStore       = userStore;
        this.cookieEncryptor = cookieEncryptor;
        this.eventPublisher  = eventPublisher;
        this.objectMapper    = objectMapper;
        this.relationshipPort   = relationshipPort;
        this.rolePermissionPort = rolePermissionPort;
        this.mfa             = new SocialLoginMfa(factorService, authStateStore, eventPublisher, redirectBaseUrl);
        this.cookies         = cookies;
        this.redirectBaseUrl = redirectBaseUrl;
    }

    @Override
    public void onAuthenticationSuccess(HttpServletRequest request,
                                        HttpServletResponse response,
                                        Authentication authentication) throws IOException {
        OAuth2User principal = (OAuth2User) authentication.getPrincipal();
        log.info("[tsk-auth/oauth2] onAuthenticationSuccess: authType={}, principalType={}, attributes={}",
                authentication.getClass().getSimpleName(),
                principal.getClass().getSimpleName(),
                principal.getAttributes().keySet());
        String userId     = principal.getAttribute(ATTR_USER_ID);
        String loginProvider = principal.getAttribute(ATTR_PROVIDER);
        boolean newUser   = Boolean.TRUE.equals(principal.getAttribute(ATTR_NEW_USER));
        String rawUserAgent = request.getHeader("User-Agent");
        String deviceInfo   = rawUserAgent != null ? rawUserAgent.substring(0, Math.min(rawUserAgent.length(), 512)) : null;
        String ipAddress    = clientIpResolver != null
                ? clientIpResolver.resolve(request.getRemoteAddr(), name -> java.util.Collections.list(request.getHeaders(name)))
                : request.getRemoteAddr();

        if (userId == null) {
            log.warn("[tsk-auth/oauth2] userId attribute missing from OAuth2 principal — aborting callback");
            response.sendRedirect(redirectBaseUrl + "/auth/error?reason=oauth2_user_missing");
            return;
        }

        // H-3: load full user so roles/permissions are real, not empty
        BaseUser user = userStore.findById(userId).orElse(null);
        if (user == null) {
            log.warn("[tsk-auth/oauth2] User {} not found after OAuth2 login — aborting callback", userId);
            response.sendRedirect(redirectBaseUrl + "/auth/error?reason=user_not_found");
            return;
        }

        // MFA: OAuth2 is still only the *primary* factor. A user who enrolled TOTP must complete
        // it here too, exactly like the credential-login flow — otherwise MFA is a no-op for
        // anyone who has (or later chooses to) sign in with Google/OIDC instead of a password.
        if (user.isMfaEnabled()) {
            mfa.begin(user, ipAddress, deviceInfo, ids, response);
            return;
        }

        // The rules a password login meets (suspended or expired subscription, cap on concurrent sessions) apply here too:
        // a social sign-in must not be a way around them.
        if (loginPolicy != null) {
            String blocked = loginPolicy.blockedReason(user, loginProvider != null ? loginProvider : "oauth2", ipAddress);
            if (blocked != null) {
                response.sendRedirect(redirectBaseUrl + "/auth/error?reason=login_not_allowed&detail="
                        + URLEncoder.encode(blocked, StandardCharsets.UTF_8));
                return;
            }
        }

        // RBAC+ReBAC: the JWT's role/permissions claims are the user's GLOBAL-scope relationships only.
        GlobalRoleClaims grants = GlobalRoleClaims.of(userId, relationshipPort, rolePermissionPort);
        String role = grants.role();
        List<String> roles = grants.roles();
        List<String> permissions = grants.permissions();
        String email             = user.getEmail();
        String provider          = loginProvider != null ? loginProvider : "oauth2";

        Instant refreshExpiry = Instant.now().plusMillis(tokenService.getRefreshExpiryMs());

        // Read BEFORE saving this login's session, otherwise every device would match itself.
        List<AuthSessionModel> historyBefore = null;
        if (newDeviceAlerts != null) {
            try { historyBefore = sessionStore.findAllByUserId(userId); } catch (Exception ignored) { /* no alert rather than a wrong one */ }
        }

        AuthSessionModel session = new AuthSessionModel();
        ids.assign(session);
        session.setUserId(userId);
        session.setExpiresAt(refreshExpiry);
        // OAuth2 login has no "remember me" toggle — always the long-lived TTL. Recorded on the
        // session (not just the initial cookie) so a later rotation through the same session-token
        // endpoint as password/PIN sessions reuses this TTL instead of the credential-flow default.
        session.setRefreshTtlMs(tokenService.getRefreshExpiryMs());
        session.setDeviceInfo(deviceInfo);
        session.setIpAddress(ipAddress);          // now stored — was missing before
        session.setLastActiveAt(Instant.now());   // initialise lastActiveAt
        session.setRevoked(false);
        AuthSessionModel saved = sessionStore.create(session);

        // Include "sid" claim for device-list "current" detection — consistent with credential flow
        Map<String, Object> claims = new HashMap<>();
        claims.put("sid", saved.getId());
        claims.put("roles", roles);
        claims.put("email_verified", user.isEmailVerified());
        claims.put("phone_number_verified", user.isPhoneVerified());
        String accessToken  = tokenService.generateAccessToken(userId, email, role, permissions, claims);
        String refreshToken = tokenService.generateRefreshToken(userId, saved.getId(), refreshExpiry, 0);

        setRefreshCookie(response, cookieEncryptor.encrypt(refreshToken));
        response.addHeader("Set-Cookie", cookies.setSessionId(saved.getId(), tokenService.getRefreshExpiryMs() / 1000));

        // H-1: publish audit event for LOGIN_SUCCESS
        eventPublisher.publish(AuthEvent.of(EventType.LOGIN_SUCCESS, userId, provider,
                ipAddress, deviceInfo, true));
        if (newDeviceAlerts != null) newDeviceAlerts.onLogin(userId, provider, ipAddress, deviceInfo, historyBefore);

        // Encode user payload as base64 JSON to avoid special-char loss in redirect params
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("userId", userId);
        payload.put("expiresIn", tokenService.getAccessExpiryMs());
        // The session id is an identifier, not a secret (the refresh cookie authenticates). Handing it over here means a
        // frontend on another host does not have to read the API host's _sid cookie to know which session to refresh.
        payload.put("sessionId", saved.getId());
        payload.put("newUser", newUser);

        String data;
        try {
            String json = objectMapper.writeValueAsString(payload);
            data = Base64.getUrlEncoder().withoutPadding()
                         .encodeToString(json.getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            data = "";
        }

        // The access token is deliberately NOT in the redirect URL: URLs are written to browser
        // history, server and proxy logs and sent in Referer headers. The refresh cookie set above is
        // the handoff - the frontend exchanges it (POST /sessions/{sessionId}/tokens) for an access token it keeps in
        // memory.
        String redirectUrl = redirectBaseUrl + "/auth/callback"
                + "?data=" + data;

        response.sendRedirect(redirectUrl);
    }

    private void setRefreshCookie(HttpServletResponse response, String encryptedToken) {
        response.addHeader("Set-Cookie", cookies.setRefresh(encryptedToken, tokenService.getRefreshExpiryMs() / 1000));
    }
}
