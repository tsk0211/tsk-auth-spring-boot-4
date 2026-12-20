package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.core.api.TskAuthApi;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.security.Principal;

/**
 * Logging in, staying logged in, and the devices you are logged in on. Everything is a noun under
 * {@code /sessions}; there is no login or logout path.
 *
 * <pre>
 * A login is a short-lived thing with its own id (ls…); the session it produces has another (SE…).
 *
 *   POST   /sessions                       start a login {identifier, method?}            201 {id, status:"pending", next}
 *   POST   /sessions/passkeys              start a passkey sign-in, no identifier          201 {id, status:"pending", next:"PASSKEY", challenge}
 *                                            (off unless passkey-login is enabled: 404)
 *   POST   /sessions/{loginId}/factors     submit the next factor {type?, value, factorId?, rememberMe?}
 *                                            201 {status:"active", accessToken, sessionId, …}  (cookies set)
 *                                            200 {status:"mfa", factors, factorId, challenge?}
 *                                            202 {status:"pending"}                          (async step)
 *   POST   /sessions/{loginId}/challenges  ask for a challenge on another factor {factorId}   200 {status:"mfa", …}
 *   GET    /sessions/{loginId}             where the login stands (poll)                   200 | 410
 *   POST   /sessions/{sessionId}/tokens    new access token from the refresh cookie        200 {accessToken, …}
 *   GET    /sessions                       my sessions, "current" marked                   200 {sessions}
 *   DELETE /sessions/{sessionId}           end one session (log out this device)           200
 *   DELETE /sessions                       end all of mine                                 200
 *   DELETE /sessions?exclude={id|current}  end all but one                                 200
 * </pre>
 *
 * A login id that is finished, expired or unknown answers <b>410</b>. Starting a login for an account that does
 * not exist answers exactly like one that does; the difference only shows (as a plain wrong-credentials 401) when
 * a factor is submitted. A session id never authenticates anyone: the refresh cookie does, and the id in the
 * {@code /tokens} path must match it.
 *
 * Replace the behaviour by registering a bean that implements this interface; the default
 * ({@link TskSessionsController}) backs off.
 */
@RequestMapping("/sessions")
public interface SessionsApi extends TskAuthApi {

    @PostMapping
    ResponseEntity<?> start(@Valid @RequestBody StartLoginRequest req, HttpServletRequest request);

    /**
     * Starts a sign-in with a passkey alone: the response carries the options for
     * {@code navigator.credentials.get}, and the browser's answer goes to {@code POST /sessions/{id}/factors} as
     * {@code value}. The default answers 404, so an application's own implementation of this interface keeps
     * compiling.
     */
    @PostMapping("/passkeys")
    default ResponseEntity<?> startPasskey(HttpServletRequest request) {
        return ResponseEntity.notFound().build();
    }

    @PostMapping("/{loginId}/factors")
    ResponseEntity<?> submitFactor(@PathVariable("loginId") String loginId, @Valid @RequestBody SubmitFactorRequest body,
                                   HttpServletRequest request, HttpServletResponse response);

    @PostMapping("/{loginId}/challenges")
    ResponseEntity<?> challenge(@PathVariable("loginId") String loginId, @Valid @RequestBody ChallengeRequest body,
                                HttpServletResponse response);

    @GetMapping("/{loginId}")
    ResponseEntity<?> status(@PathVariable("loginId") String loginId);

    @PostMapping("/{sessionId}/tokens")
    ResponseEntity<?> refresh(@PathVariable("sessionId") String sessionId,
                              HttpServletRequest request, HttpServletResponse response);

    @GetMapping
    ResponseEntity<?> list(Principal principal);

    @DeleteMapping("/{sessionId}")
    ResponseEntity<?> revoke(@PathVariable("sessionId") String sessionId, Principal principal,
                             HttpServletResponse response);

    @DeleteMapping
    ResponseEntity<?> revokeMany(@RequestParam(value = "exclude", required = false) String exclude,
                                 Principal principal, HttpServletResponse response);

    // ── Request bodies ────────────────────────────────────────────────────────

    class StartLoginRequest {
        /** User's email, username, or phone number. */
        @NotBlank(message = "identifier is required")
        @Size(max = 320, message = "identifier must be at most 320 characters")
        private String identifier;

        /** How the person wants to sign in: "password", "pin", ...; the server picks its default if absent. */
        @Size(max = 32, message = "method must be at most 32 characters")
        private String method;

        public StartLoginRequest() {}
        public StartLoginRequest(String identifier, String method) { this.identifier = identifier; this.method = method; }

        public String getIdentifier() { return identifier; }
        public void setIdentifier(String identifier) { this.identifier = identifier; }

        public String getMethod() { return method; }
        public void setMethod(String method) { this.method = method; }
    }

    class SubmitFactorRequest {
        /** The kind of factor ("PASSWORD", "TOTP", ...). The first step is fixed by how the login started; a second step may narrow to a type. */
        @Size(max = 32, message = "type must be at most 32 characters")
        private String type;

        /** The password, PIN or code; a WebAuthn assertion as a JSON object (so it can be long). */
        @NotBlank(message = "value is required")
        @Size(max = 16000, message = "value must be at most 16000 characters")
        private String value;

        /** Second step only: answer with this one factor (an id from the previous response). */
        @Size(max = 100, message = "factorId must be at most 100 characters")
        private String factorId;

        /** "Remember me" — a long-lived (7 day) refresh cookie instead of the short (4 hour) default. */
        private boolean rememberMe;

        public String getType() { return type; }
        public void setType(String type) { this.type = type; }

        public String getValue() { return value; }
        public void setValue(String value) { this.value = value; }

        public String getFactorId() { return factorId; }
        public void setFactorId(String factorId) { this.factorId = factorId; }

        public boolean isRememberMe() { return rememberMe; }
        public void setRememberMe(boolean rememberMe) { this.rememberMe = rememberMe; }
    }

    class ChallengeRequest {
        @NotBlank(message = "factorId is required")
        @Size(max = 100, message = "factorId must be at most 100 characters")
        private String factorId;

        public String getFactorId() { return factorId; }
        public void setFactorId(String factorId) { this.factorId = factorId; }
    }
}
