package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.core.model.AuthStepResult;
import dev.tsk.auth.core.model.AuthTokenPair;
import dev.tsk.auth.core.util.AuthCookies;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;

import java.net.URI;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The bodies, status codes and cookies of {@link TskSessionsController}'s answers, so the controller keeps only the
 * request handling. Holds the cookie settings; everything else is a plain function of its arguments.
 */
final class SessionResponses {

    private final AuthCookies cookies;

    SessionResponses(AuthCookies cookies) {
        this.cookies = cookies;
    }

    // ── Bodies ────────────────────────────────────────────────────────────────

    /** A login that ended with tokens: the cookies are set and the body carries the access token. */
    ResponseEntity<?> tokens(AuthTokenPair pair, HttpServletRequest request, HttpServletResponse response) {
        setRefreshCookie(response, pair.refreshToken(), pair.refreshExpiresInMs());
        setSessionIdCookie(response, pair.sessionId(), pair.refreshExpiresInMs());
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("status", "active");
        body.put("accessToken", pair.accessToken());
        body.put("sessionId",   pair.sessionId());
        body.put("expiresInMs", pair.expiresInMs());
        body.put("userId",      pair.userId());
        body.put("email",       pair.email() != null ? pair.email() : "");
        body.put("role",        pair.role() != null ? pair.role() : "");
        body.put("permissions", pair.permissions());
        ResponseEntity.BodyBuilder created = request != null
                ? ResponseEntity.created(locationOf(request, pair.sessionId()))
                : ResponseEntity.status(HttpStatus.CREATED);
        return created.body(body);
    }

    /** Async step (a link or code was sent): the client waits and polls GET /sessions/{loginId}. */
    static ResponseEntity<?> pending(AuthStepResult step, String loginId) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("status", "pending");
        body.put("id", step.getStateId() != null ? step.getStateId() : loginId);
        body.put("message", step.getMessage() != null ? step.getMessage() : "Check your inbox");
        return ResponseEntity.accepted().body(body);
    }

    static ResponseEntity<?> mfaBody(AuthStepResult step, String loginId) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("status", "mfa");
        body.put("id", step.getStateId() != null ? step.getStateId() : loginId);
        body.put("mfaType", step.getMfaType() != null ? step.getMfaType() : "TOTP");
        body.putAll(step.getDetails());   // factors, factorId, challenge
        return ResponseEntity.ok(body);
    }

    static ResponseEntity<?> gone(AuthStepResult step) {
        return ResponseEntity.status(HttpStatus.GONE).body(errorBody(step.getMessage()));
    }

    /** {@code {path before /sessions}}/sessions/{id}: where the new thing can be read. */
    static URI locationOf(HttpServletRequest request, String id) {
        String uri = request.getRequestURI();
        int at = uri.indexOf("/sessions");
        String prefix = at >= 0 ? uri.substring(0, at) : "";
        return URI.create(prefix + "/sessions/" + id);
    }

    /** A key authenticates as its owner; listing or ending the owner's sessions is for the person (see ApiKeyCallers). */
    static ResponseEntity<?> apiKeyRefused() {
        return ResponseEntity.status(HttpStatus.FORBIDDEN).body(errorBody("API keys cannot manage sessions. Sign in as the user."));
    }

    static ResponseEntity<?> badRequest(String msg)   {
        return ResponseEntity.badRequest().body(errorBody(msg));
    }

    static ResponseEntity<?> unauthorized(String msg) {
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(errorBody(msg));
    }

    static Map<String, Object> errorBody(String msg) {
        return Map.of("success", false, "message", msg != null ? msg : "Authentication failed");
    }

    // ── Cookies ───────────────────────────────────────────────────────────────

    /**
     * @param maxAgeMs how long this refresh token is valid for, in milliseconds — the "Remember
     *                 me" (7 day) or default (4 hour) TTL chosen when it was issued (see
     *                 AuthOrchestrator#issueTokens), not a fixed config value. Max-Age is a
     *                 seconds attribute, so this is divided down below.
     */
    void setRefreshCookie(HttpServletResponse response, String value, long maxAgeMs) {
        response.addHeader("Set-Cookie", cookies.setRefresh(value, maxAgeMs / 1000));
    }

    void setSessionIdCookie(HttpServletResponse response, String sessionId, long maxAgeMs) {
        response.addHeader("Set-Cookie", cookies.setSessionId(sessionId, maxAgeMs / 1000));
    }

    void clearCookies(HttpServletResponse response) {
        response.addHeader("Set-Cookie", cookies.clearSessionId());
        response.addHeader("Set-Cookie", cookies.clearRefresh());
    }

    /** The refresh cookie's value, or null. */
    String refreshCookie(HttpServletRequest request) {
        if (request.getCookies() == null) return null;
        return Arrays.stream(request.getCookies())
                .filter(c -> cookies.refreshName().equals(c.getName()))
                .map(Cookie::getValue)
                .findFirst().orElse(null);
    }
}
