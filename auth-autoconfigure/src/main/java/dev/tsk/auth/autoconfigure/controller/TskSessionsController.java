package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.autoconfigure.orchestrator.AuthOrchestrator;
import dev.tsk.auth.spring.security.ApiKeyCallers;
import dev.tsk.auth.autoconfigure.security.ClientIpExtractor;
import dev.tsk.auth.autoconfigure.security.DeviceInfoParser;
import dev.tsk.auth.autoconfigure.security.TskAuthDetails;
import dev.tsk.auth.core.model.AuthState;
import dev.tsk.auth.core.model.AuthStepResult;
import dev.tsk.auth.core.model.AuthTokenPair;
import dev.tsk.auth.core.util.AuthCookies;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.RestController;

import java.security.Principal;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Default {@link SessionsApi}: thin HTTP layer over {@link AuthOrchestrator}, which owns the rules. This class
 * turns its results into status codes, bodies and the two cookies.
 */
@RestController
public class TskSessionsController implements SessionsApi {

    private final AuthOrchestrator   orchestrator;
    private final ClientIpExtractor  ipExtractor;

    private final SessionResponses responses;

    /** A value longer than this is only accepted when it is a JSON object (a WebAuthn assertion). */
    private static final int MAX_PLAIN_VALUE = 256;

    public TskSessionsController(AuthOrchestrator orchestrator, ClientIpExtractor ipExtractor, AuthCookies cookies) {
        this.orchestrator = orchestrator;
        this.ipExtractor  = ipExtractor;
        this.responses    = new SessionResponses(cookies);
    }

    // Optional: logins started per client address. Null limiter, or a limit of 0 = no limit.
    private dev.tsk.auth.core.port.RateLimiter startLimiter;
    private int startsPerWindow;
    private java.time.Duration startWindow = java.time.Duration.ofMinutes(1);

    public void setLoginStartLimit(dev.tsk.auth.core.port.RateLimiter limiter, int requests, java.time.Duration window) {
        this.startLimiter = limiter;
        this.startsPerWindow = requests;
        if (window != null) this.startWindow = window;
    }

    // ── A login ───────────────────────────────────────────────────────────────

    @Override
    public ResponseEntity<?> start(StartLoginRequest req, HttpServletRequest request) {
        ResponseEntity<?> limited = startLimited(request);
        if (limited != null) return limited;
        AuthStepResult result = orchestrator.identify(req.getIdentifier(), req.getMethod());
        if (result.isFailed()) {
            // The only failure here is a method this server does not offer: about the request, not the account.
            return SessionResponses.badRequest(result.getMessage());
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("id", result.getStateId());
        body.put("status", "pending");
        body.put("next", result.getMessage());   // the factor type to submit first
        return ResponseEntity.created(SessionResponses.locationOf(request, result.getStateId())).body(body);
    }

    @Override
    public ResponseEntity<?> startPasskey(HttpServletRequest request) {
        ResponseEntity<?> limited = startLimited(request);
        if (limited != null) return limited;
        return orchestrator.startPasskeyLogin()
                .<ResponseEntity<?>>map(started -> {
                    Map<String, Object> body = new LinkedHashMap<>();
                    body.put("id", started.loginId());
                    body.put("status", "pending");
                    body.put("next", dev.tsk.auth.core.provider.PasskeyLoginProvider.TYPE);
                    body.put("challenge", started.challenge());
                    return ResponseEntity.created(SessionResponses.locationOf(request, started.loginId())).body(body);
                })
                .orElseGet(() -> ResponseEntity.notFound().build());
    }

    /** Starting a login stores a pending state, so it is limited per client address; null when within the limit. */
    private ResponseEntity<?> startLimited(HttpServletRequest request) {
        if (startLimiter == null || startsPerWindow <= 0) return null;
        dev.tsk.auth.core.port.RateLimiter.Decision decision =
                startLimiter.tryAcquire("login-start:" + ipExtractor.extract(request), startsPerWindow, startWindow);
        if (decision.allowed()) return null;
        return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                .header("Retry-After", String.valueOf(Math.max(1, decision.retryAfter().toSeconds())))
                .body(Map.of("success", false, "message", "Too many sign-in attempts from this address. Try again shortly."));
    }

    @Override
    public ResponseEntity<?> submitFactor(String loginId, SubmitFactorRequest body, HttpServletRequest request,
                                          HttpServletResponse response) {
        if (!isValidLoginId(loginId)) return SessionResponses.badRequest("invalid login id");
        String value = body.getValue();
        if (value.length() > MAX_PLAIN_VALUE && !value.stripLeading().startsWith("{")) {
            return SessionResponses.badRequest("value must be at most " + MAX_PLAIN_VALUE + " characters");
        }
        String ip        = ipExtractor.extract(request);
        String userAgent = DeviceInfoParser.sanitize(request.getHeader("User-Agent"));
        Object result = orchestrator.submitFactor(loginId, body.getType(), body.getFactorId(), value,
                ip, userAgent, body.isRememberMe());
        return render(result, loginId, request, response);
    }

    @Override
    public ResponseEntity<?> challenge(String loginId, ChallengeRequest body, HttpServletResponse response) {
        if (!isValidLoginId(loginId)) return SessionResponses.badRequest("invalid login id");
        return render(orchestrator.challengeMfa(loginId, body.getFactorId()), loginId, null, response);
    }

    @Override
    public ResponseEntity<?> status(String loginId) {
        if (!isValidLoginId(loginId)) return SessionResponses.badRequest("invalid login id");
        AuthStepResult result = orchestrator.loginStatus(loginId);
        if (result.isGone()) return SessionResponses.gone(result);
        if (result.isMfaRequired()) return SessionResponses.mfaBody(result, loginId);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("id", loginId);
        body.put("status", "pending");
        body.put("next", result.getMessage());
        return ResponseEntity.ok(body);
    }

    // ── Staying logged in ─────────────────────────────────────────────────────

    /**
     * Validates the refresh cookie (the only credential here), checks the session in the path is the cookie's own,
     * checks the session has not been revoked, and issues a new access token. Revocation is enforced here: a revoked
     * session's next refresh is a 401, so it lasts at most one access-token lifetime.
     */
    @Override
    public ResponseEntity<?> refresh(String sessionId, HttpServletRequest request, HttpServletResponse response) {
        String cookieValue = responses.refreshCookie(request);
        if (cookieValue == null) {
            return SessionResponses.unauthorized("No refresh token found");
        }

        AuthOrchestrator.RefreshResult result = orchestrator.refresh(cookieValue, ipExtractor.extract(request), sessionId);
        if (result.isMismatch()) {
            // Nothing was rotated and the cookie is left alone: the caller named a session that is not theirs.
            return ResponseEntity.status(HttpStatus.FORBIDDEN).body(SessionResponses.errorBody(result.error()));
        }
        if (!result.success()) {
            responses.clearCookies(response);
            return SessionResponses.unauthorized(result.error());
        }

        // If the refresh token was rotated, push the new cookie — Max-Age matches whichever
        // lifetime class (remembered vs. not) this session was created with, not a fixed default.
        if (result.encryptedCookie() != null) {
            responses.setRefreshCookie(response, result.encryptedCookie(), result.refreshExpiresInMs());
            responses.setSessionIdCookie(response, result.sessionId(), result.refreshExpiresInMs());
        }

        return ResponseEntity.ok(Map.of(
                "accessToken", result.accessToken(),
                "expiresInMs", result.expiresInMs(),
                "sessionId",   result.sessionId()
        ));
    }

    // ── My sessions ───────────────────────────────────────────────────────────

    @Override
    public ResponseEntity<?> list(Principal principal) {
        if (principal == null) return SessionResponses.unauthorized("Authentication required");
        if (ApiKeyCallers.is(principal)) return SessionResponses.apiKeyRefused();
        return ResponseEntity.ok(Map.of(
                "sessions", orchestrator.listSessions(principal.getName(), TskAuthDetails.sessionIdOf(principal))));
    }

    @Override
    public ResponseEntity<?> revoke(String sessionId, Principal principal, HttpServletResponse response) {
        if (principal == null) return SessionResponses.unauthorized("Authentication required");
        if (ApiKeyCallers.is(principal)) return SessionResponses.apiKeyRefused();
        boolean revoked;
        try {
            revoked = orchestrator.logoutSession(sessionId, principal.getName());
        } catch (SecurityException notYours) {
            revoked = false;   // someone else's session looks exactly like a missing one
        }
        if (!revoked) return ResponseEntity.status(HttpStatus.NOT_FOUND).body(SessionResponses.errorBody("Session not found"));
        if (sessionId.equals(TskAuthDetails.sessionIdOf(principal))) responses.clearCookies(response);
        return ResponseEntity.ok(Map.of("message", "Session revoked"));
    }

    @Override
    public ResponseEntity<?> revokeMany(String exclude, Principal principal, HttpServletResponse response) {
        if (principal == null) return SessionResponses.unauthorized("Authentication required");
        if (ApiKeyCallers.is(principal)) return SessionResponses.apiKeyRefused();
        if (exclude == null) {
            // Every session of the caller, this one included: the cookies go too.
            orchestrator.logoutAll(principal.getName());
            responses.clearCookies(response);
            return ResponseEntity.ok(Map.of("message", "All sessions revoked"));
        }
        String keep = "current".equals(exclude) ? TskAuthDetails.sessionIdOf(principal) : exclude;
        if (keep == null || keep.isBlank()) {
            return SessionResponses.badRequest("There is no current session to keep; name a session id in exclude");
        }
        orchestrator.logoutOtherSessions(principal.getName(), keep);
        return ResponseEntity.ok(Map.of("message", "All other sessions revoked"));
    }

    // ── Rendering ─────────────────────────────────────────────────────────────

    /** Turns what the orchestrator returned for a login step into the response, setting cookies on success. */
    private ResponseEntity<?> render(Object result, String loginId, HttpServletRequest request,
                                     HttpServletResponse response) {
        if (result instanceof AuthStepResult step) {
            if (step.isGone()) return SessionResponses.gone(step);
            if (step.isFailed()) return SessionResponses.unauthorized(step.getMessage());
            if (step.isPending()) return SessionResponses.pending(step, loginId);
            if (step.isMfaRequired()) return SessionResponses.mfaBody(step, loginId);
        }
        if (result instanceof AuthTokenPair pair) return responses.tokens(pair, request, response);
        return ResponseEntity.ok(result);
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    /** Rejects a malformed login id (wrong prefix, alphabet or length) before it reaches the state store. */
    private boolean isValidLoginId(String loginId) {
        return loginId != null && loginId.length() <= 64 && ids.isValid(AuthState.class, loginId);
    }

    /** Shared id assigner; Spring replaces the default with the configured bean. */
    private dev.tsk.auth.core.id.IdAssigner ids = dev.tsk.auth.core.id.IdAssigner.withDefaults();

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setIds(dev.tsk.auth.core.id.IdAssigner ids) { this.ids = ids; }
}
