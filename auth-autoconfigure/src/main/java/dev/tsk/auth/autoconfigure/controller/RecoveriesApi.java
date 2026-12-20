package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.autoconfigure.validation.StrongPassword;
import dev.tsk.auth.core.api.TskAuthApi;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;

/**
 * Account recovery by email. Both routes are public.
 *
 * <pre>
 *   POST /recoveries                 {email}                  202, always the same reply (no account lookup oracle)
 *   POST /recoveries/validations     {token}                  200 usable; 400 bad or used token; 410 expired (changes nothing)
 *   POST /recoveries/confirmations   {token, newPassword}     200 reset; 400 bad or used token; 410 expired
 * </pre>
 *
 * The emailed link points at the <i>frontend</i>, whose page POSTs the token here: the token travels in the body,
 * never in a path, so it stays out of access logs. A confirmation ends every session of the account and voids its
 * live access tokens.
 *
 * Replace the behaviour by registering a bean that implements this interface.
 */
@RequestMapping("/recoveries")
public interface RecoveriesApi extends TskAuthApi {

    @PostMapping
    ResponseEntity<?> start(@Valid @RequestBody StartRecoveryRequest req);

    @PostMapping("/confirmations")
    ResponseEntity<?> confirm(@Valid @RequestBody ConfirmRecoveryRequest req);

    /**
     * Whether a reset link still works, so a page can say so before the person types a new password. Changes
     * nothing. The default answers 404, so an application's own implementation of this interface keeps compiling.
     */
    @PostMapping("/validations")
    default ResponseEntity<?> validate(@Valid @RequestBody ValidateRecoveryRequest req) {
        return ResponseEntity.notFound().build();
    }

    record ValidateRecoveryRequest(
            @NotBlank(message = "token is required")
            @Size(max = 256, message = "token must be at most 256 characters") String token) {}

    record StartRecoveryRequest(
            @NotBlank(message = "email is required")
            @Size(max = 320, message = "email must be at most 320 characters") String email) {}

    record ConfirmRecoveryRequest(
            @NotBlank(message = "token is required")
            @Size(max = 256, message = "token must be at most 256 characters") String token,
            @NotBlank(message = "newPassword is required")
            @StrongPassword String newPassword) {}
}
