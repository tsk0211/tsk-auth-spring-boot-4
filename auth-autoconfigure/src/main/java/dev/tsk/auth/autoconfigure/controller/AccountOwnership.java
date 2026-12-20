package dev.tsk.auth.autoconfigure.controller;

import dev.tsk.auth.core.api.AccountAccess;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;

import java.security.Principal;
import java.util.Map;

/** Turns {@link AccountAccess} into the HTTP answer every {@code /accounts/{id}} controller gives. */
final class AccountOwnership {

    private AccountOwnership() {}

    /**
     * 401 without a caller, 403 when the path id is not the caller's own or the caller is an API key (a key
     * authenticates as its owner, so it would otherwise pass the ownership test); null when allowed.
     */
    static ResponseEntity<?> deny(String pathId, Principal caller) {
        return switch (AccountAccess.check(pathId, caller)) {
            case ALLOWED -> dev.tsk.auth.spring.security.ApiKeyCallers.is(caller)
                    ? body(HttpStatus.FORBIDDEN, "API keys cannot manage the account. Sign in as the user.")
                    : null;
            case UNAUTHENTICATED -> body(HttpStatus.UNAUTHORIZED, "Authentication required");
            case FORBIDDEN -> body(HttpStatus.FORBIDDEN, "Not your account");
        };
    }

    private static ResponseEntity<?> body(HttpStatus status, String message) {
        return ResponseEntity.status(status).body(Map.of("success", false, "message", message));
    }
}
