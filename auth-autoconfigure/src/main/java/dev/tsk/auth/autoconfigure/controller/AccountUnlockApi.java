package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.core.api.TskAuthApi;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;

/**
 * Unlocking an account that too many failed sign-ins locked. Both routes are public: the owner cannot sign in.
 *
 * <pre>
 *   POST /account-unlocks                  {email}         202, always the same reply; emails a code to a locked account
 *   POST /account-unlocks/confirmations    {email, code}   200 unlocked; 400 wrong, used or expired code
 * </pre>
 *
 * A code is also emailed the moment the account locks. Replace the behaviour by registering a bean that implements
 * this interface, or replace only the logic with your own {@code AccountUnlock} bean.
 */
@RequestMapping("/account-unlocks")
public interface AccountUnlockApi extends TskAuthApi {

    @PostMapping
    ResponseEntity<?> start(@Valid @RequestBody StartUnlockRequest req);

    @PostMapping("/confirmations")
    ResponseEntity<?> confirm(@Valid @RequestBody ConfirmUnlockRequest req);

    record StartUnlockRequest(
            @NotBlank(message = "email is required")
            @Size(max = 320, message = "email must be at most 320 characters") String email) {}

    record ConfirmUnlockRequest(
            @NotBlank(message = "email is required")
            @Size(max = 320, message = "email must be at most 320 characters") String email,
            @NotBlank(message = "code is required")
            @Pattern(regexp = "\\s*\\d{6}\\s*", message = "code must be 6 digits") String code) {}
}
