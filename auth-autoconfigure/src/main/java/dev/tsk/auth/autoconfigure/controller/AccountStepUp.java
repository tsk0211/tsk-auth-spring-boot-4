package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.autoconfigure.event.EventPublishing;
import dev.tsk.auth.autoconfigure.security.ClientIpExtractor;
import dev.tsk.auth.core.mfa.FactorService;
import dev.tsk.auth.core.model.BaseUser;
import dev.tsk.auth.core.model.UserCredential;
import dev.tsk.auth.core.port.AttemptTracker;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import dev.tsk.auth.core.port.CredentialStore;
import dev.tsk.auth.core.port.UserStore;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.Map;
import java.util.function.Supplier;

/** The step-up check {@link TskAccountController} asks for before a sensitive change to an account. */
final class AccountStepUp {

    private final UserStore             userStore;
    private final CredentialStore       credentialStore;
    private final PasswordEncoder encoder;
    private final AuthEventPublisher    events;        // null = no events
    private final ClientIpExtractor     ipExtractor;   // null = use the raw remote address

    private AttemptTracker attempts;
    private Supplier<FactorService> factorService = () -> null;

    AccountStepUp(UserStore userStore, CredentialStore credentialStore, PasswordEncoder encoder,
                  AuthEventPublisher events, ClientIpExtractor ipExtractor) {
        this.userStore       = userStore;
        this.credentialStore = credentialStore;
        this.encoder         = encoder;
        this.events          = events;
        this.ipExtractor     = ipExtractor;
    }

    void setAttemptTracker(AttemptTracker attempts) { this.attempts = attempts; }

    void setFactorService(Supplier<FactorService> factorService) { this.factorService = factorService; }

    private static final String STEP_UP_HEADER = "X-Step-Up-Code";

    private void stepUpFailed(HttpServletRequest request, String userId, String proof) {
        EventPublishing.publish(events, ipExtractor, request, EventType.STEP_UP_FAILED, userId, "local", false,
                Map.of("proof", proof, "path", request.getRequestURI()));
    }

    /**
     * Proof that the person is at the keyboard, for actions a stolen access token (five minutes, and stealable) must not
     * be enough for: the account's password when it has one; otherwise a current second-factor code. An account with
     * neither a password nor a second factor must first set a password through recovery (which proves the mailbox).
     * Wrong answers count against a limit. Null when confirmed.
     */
    ResponseEntity<?> confirm(String id, String password, HttpServletRequest request) {
        String lockKey = "account-confirm:" + id;
        if (attempts != null && attempts.isLocked(lockKey)) {
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS).body(AccountResponses.errorBody("Too many attempts. Try again later."));
        }
        UserCredential cred = credentialStore.findByUserId(id).orElse(null);
        if (cred != null && cred.hasPassword()) {
            if (password == null || password.isBlank() || !encoder.matches(password, cred.getPasswordHash())) {
                if (attempts != null) attempts.recordFailure(lockKey);
                stepUpFailed(request, id, "password");
                return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(AccountResponses.errorBody("The account password is required and must be correct"));
            }
            if (attempts != null) attempts.recordSuccess(lockKey);
            return null;
        }
        FactorService factors = factorService.get();
        if (factors == null || factors.activeFactors(id).isEmpty()) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN).body(AccountResponses.errorBody(
                    "This account has no password and no second factor to confirm with. Set a password through account recovery first."));
        }
        String code = request.getHeader(STEP_UP_HEADER);
        if (code == null || code.isBlank()) {
            return ResponseEntity.badRequest().body(AccountResponses.errorBody("Send a current second-factor code or a backup code in the " + STEP_UP_HEADER + " header"));
        }
        BaseUser user = userStore.findById(id).orElse(null);
        if (user == null || !factors.verifyAny(user, code.trim())) {
            if (attempts != null) attempts.recordFailure(lockKey);
            stepUpFailed(request, id, "second-factor code");
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(AccountResponses.errorBody("Invalid code"));
        }
        if (attempts != null) attempts.recordSuccess(lockKey);
        return null;
    }
}
