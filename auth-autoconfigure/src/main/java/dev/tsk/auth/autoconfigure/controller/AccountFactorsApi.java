package dev.tsk.auth.autoconfigure.controller;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.security.Principal;

/**
 * Second factors and backup codes of the caller's own account. The id in the path must be the caller's
 * own; any other id is a 403. Nouns only: the factor <i>type</i> (TOTP, EMAIL, WEBAUTHN, SMS) is a body
 * value, never part of a path.
 *
 * <pre>
 *   GET    /accounts/{id}/factors               list (pending and active, no secrets)
 *   POST   /accounts/{id}/factors               start enrolling {type, label?, address?, phone?}
 *   PATCH  /accounts/{id}/factors/{factorId}    confirm {proof}; the first one returns the backup codes
 *   DELETE /accounts/{id}/factors/{factorId}    remove (active ones need the X-Step-Up-Code header)
 *   POST   /accounts/{id}/factors/{factorId}/challenges   send / build a step-up challenge for that factor
 *   GET    /accounts/{id}/backupcodes           the unused backup codes (X-Step-Up-Code)
 *   POST   /accounts/{id}/backupcodes           new set, the old one stops working (X-Step-Up-Code)
 * </pre>
 *
 * This is an interface so an app can replace the behaviour by registering its own implementation: the
 * default ({@link TskAccountFactorsController}) backs off when another bean implements it.
 */
@RequestMapping("/accounts/{id}")
public interface AccountFactorsApi extends dev.tsk.auth.core.api.TskAuthApi {

    String STEP_UP_HEADER = "X-Step-Up-Code";

    @GetMapping("/factors")
    ResponseEntity<?> list(@PathVariable("id") String id, Principal principal);

    @PostMapping("/factors")
    ResponseEntity<?> enroll(@PathVariable("id") String id,
                             @Valid @RequestBody FactorEnrollRequest body,
                             Principal principal, HttpServletRequest request);

    @PatchMapping("/factors/{factorId}")
    ResponseEntity<?> confirm(@PathVariable("id") String id, @PathVariable("factorId") String factorId,
                              @Valid @RequestBody FactorConfirmRequest body,
                              Principal principal, HttpServletRequest request);

    @DeleteMapping("/factors/{factorId}")
    ResponseEntity<?> remove(@PathVariable("id") String id, @PathVariable("factorId") String factorId,
                             @RequestHeader(value = STEP_UP_HEADER, required = false) String stepUpCode,
                             Principal principal, HttpServletRequest request);

    /** Asks for a step-up challenge on an active factor (send the email code, build WebAuthn options). */
    @PostMapping("/factors/{factorId}/challenges")
    ResponseEntity<?> challenge(@PathVariable("id") String id, @PathVariable("factorId") String factorId,
                                Principal principal);

    @GetMapping("/backupcodes")
    ResponseEntity<?> backupCodes(@PathVariable("id") String id,
                                  @RequestHeader(value = STEP_UP_HEADER, required = false) String stepUpCode,
                                  Principal principal);

    @PostMapping("/backupcodes")
    ResponseEntity<?> newBackupCodes(@PathVariable("id") String id,
                                     @RequestHeader(value = STEP_UP_HEADER, required = false) String stepUpCode,
                                     Principal principal, HttpServletRequest request);
}
