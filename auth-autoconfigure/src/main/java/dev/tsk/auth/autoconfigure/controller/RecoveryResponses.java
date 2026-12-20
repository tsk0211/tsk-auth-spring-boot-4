package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.core.model.UserCredential;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;

import java.time.Instant;
import java.util.Map;

/** The answers {@link TskRecoveriesController} gives for an unusable link and for a reset request. */
final class RecoveryResponses {

    private RecoveryResponses() {}

    /** The answer for a token that cannot be used, or {@code null} when it can. */
    static ResponseEntity<?> unusableToken(UserCredential cred) {
        if (cred == null || cred.isResetTokenUsed()) {
            return tokenInvalid();
        }
        if (cred.getResetTokenExpiresAt() == null || !Instant.now().isBefore(cred.getResetTokenExpiresAt())) {
            return ResponseEntity.status(HttpStatus.GONE)
                    .body(error("This reset link has expired. Please request a new one."));
        }
        return null;
    }

    static ResponseEntity<?> tokenInvalid() {
        return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                .body(Map.of("success", false,
                             "message", "Invalid or already-used reset link. Please request a new one."));
    }

    static Map<String, Object> genericResponse() {
        return Map.of("success", true,
                      "message", "If that email is registered, a password-reset link has been sent.");
    }

    static Map<String, Object> error(String msg) {
        return Map.of("success", false, "message", msg);
    }
}
