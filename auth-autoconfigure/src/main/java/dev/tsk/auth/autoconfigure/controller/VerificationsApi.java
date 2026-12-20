package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.core.api.TskAuthApi;
import dev.tsk.auth.core.port.EmailVerificationPort;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;

import java.util.Map;

/**
 * Email verification. Both routes are public.
 *
 * <pre>
 *   POST /verifications                {email}                   202, always the same reply: send a new verification email
 *   POST /verifications/confirmations  {token} | {email, code}   200 verified; 400 invalid; 410 expired
 * </pre>
 *
 * POST, never GET: mail scanners and link prefetchers fetch GET URLs and would burn the token. The emailed link
 * points at the <i>frontend</i>, whose page POSTs here. The work is done by an {@link EmailVerificationPort}
 * (auth-mailer provides one); without it every call answers 503 and the rest of the library works unchanged.
 *
 * Replace the behaviour by registering a bean that implements this interface.
 */
@RequestMapping("/verifications")
public interface VerificationsApi extends TskAuthApi {

    @PostMapping
    ResponseEntity<Map<String, Object>> start(@jakarta.validation.Valid @RequestBody(required = false) StartVerificationRequest req,
                                              HttpServletRequest http);

    @PostMapping("/confirmations")
    ResponseEntity<Map<String, Object>> confirm(@jakarta.validation.Valid @RequestBody(required = false) ConfirmVerificationRequest req,
                                                @CookieValue(name = EmailVerificationPort.CHALLENGE_COOKIE, required = false) String handle,
                                                HttpServletRequest http);

    record StartVerificationRequest(
            @jakarta.validation.constraints.Size(max = 320, message = "email must be at most 320 characters") String email) {}

    record ConfirmVerificationRequest(
            @jakarta.validation.constraints.Size(max = 256, message = "token must be at most 256 characters") String token,
            @jakarta.validation.constraints.Size(max = 320, message = "email must be at most 320 characters") String email,
            @jakarta.validation.constraints.Size(max = 24, message = "code must be at most 24 characters") String code) {}
}
