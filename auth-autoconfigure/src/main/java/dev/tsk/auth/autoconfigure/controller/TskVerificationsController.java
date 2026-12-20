package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.autoconfigure.security.ClientIpExtractor;
import dev.tsk.auth.core.port.EmailVerificationPort;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;
import java.util.regex.Pattern;

/** Default {@link VerificationsApi}: delegates to the {@link EmailVerificationPort} (auth-mailer provides one). */
@RestController
public class TskVerificationsController implements VerificationsApi {

    static final String GENERIC_RESEND_MESSAGE =
            "If an account with that email exists and is not yet verified, a new verification email has been sent.";

    // Letters, digits and the "-" before optional check digits; the exact length and alphabet are the mailer's configuration.
    private static final Pattern CODE = Pattern.compile("^[A-Za-z0-9\\- ]{4,24}$");
    private static final int MAX_TOKEN_LENGTH = 256;
    private static final int MAX_EMAIL_LENGTH = 320;

    private final ObjectProvider<EmailVerificationPort> port;
    private final ClientIpExtractor ipExtractor;

    public TskVerificationsController(ObjectProvider<EmailVerificationPort> port, ClientIpExtractor ipExtractor) {
        this.port = port;
        this.ipExtractor = ipExtractor;
    }

    @Override
    public ResponseEntity<Map<String, Object>> confirm(ConfirmVerificationRequest req, String handle,
                                                       HttpServletRequest http) {
        EmailVerificationPort verification = port.getIfAvailable();
        if (verification == null) return unavailable();
        if (req == null) return badRequest();
        String ip = ip(http);

        EmailVerificationPort.Outcome outcome;
        if (req.token() != null && !req.token().isBlank()) {
            if (req.token().length() > MAX_TOKEN_LENGTH) return badRequest();
            outcome = verification.verifyToken(req.token(), ip);
        } else if (req.email() != null && req.code() != null) {
            if (req.email().length() > MAX_EMAIL_LENGTH || !CODE.matcher(req.code().trim()).matches()) return badRequest();
            outcome = verification.verifyCode(req.email(), req.code(), handle == null ? "" : handle, ip);
        } else {
            return badRequest();
        }

        return switch (outcome) {
            // refreshRequired: the verified claim travels in the token, so the client should refresh it now.
            case VERIFIED -> ResponseEntity.ok(Map.of("verified", true, "refreshRequired", true));
            // Distinguishable only because the user can act on it: ask for a new email.
            case EXPIRED -> ResponseEntity.status(HttpStatus.GONE).body(Map.of("error", "token_expired"));
            case INVALID -> ResponseEntity.badRequest().body(Map.of("error", "invalid_token"));
        };
    }

    /** Always the same 202, whether or not the account exists; the work happens in the background. */
    @Override
    public ResponseEntity<Map<String, Object>> start(StartVerificationRequest req, HttpServletRequest http) {
        EmailVerificationPort verification = port.getIfAvailable();
        if (verification == null) return unavailable();
        if (req != null && req.email() != null && req.email().length() <= MAX_EMAIL_LENGTH) {
            verification.resend(req.email(), ip(http));
        }
        return ResponseEntity.accepted().body(Map.of("message", GENERIC_RESEND_MESSAGE));
    }

    private String ip(HttpServletRequest http) {
        return ipExtractor != null ? ipExtractor.extract(http) : http.getRemoteAddr();
    }

    private static ResponseEntity<Map<String, Object>> badRequest() {
        return ResponseEntity.badRequest().body(Map.of("error", "invalid_request"));
    }

    private static ResponseEntity<Map<String, Object>> unavailable() {
        return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).body(Map.of(
                "error", "email_verification_unavailable",
                "message", "Email verification is not configured on this server."));
    }
}
