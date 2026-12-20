package dev.tsk.auth.autoconfigure.security;

import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import dev.tsk.auth.core.password.PasswordPolicyException;
import dev.tsk.auth.core.password.PasswordViolation;

import java.util.Map;

/**
 * Handles authentication failures raised outside the DispatcherServlet's normal
 * handler-mapped flow — specifically {@link InvalidTokenException}, thrown by
 * {@link JwtAuthFilter} and routed here via HandlerExceptionResolver.resolveException().
 *
 * Must be global (@RestControllerAdvice), not a per-controller @ExceptionHandler:
 * a filter-originated exception has no matched handler bound to the request.
 *
 * @Order(HIGHEST_PRECEDENCE): Spring resolves @ExceptionHandlers across multiple
 * @RestControllerAdvice beans by trying each advice IN ORDER and stopping at the first one
 * with ANY applicable handler — it does not keep searching other advices for a more specific
 * match. A consuming app's own catch-all `@ExceptionHandler(Exception.class)` is unordered
 * (implicitly LOWEST_PRECEDENCE) and, depending on bean registration order, can end up checked
 * before this one — swallowing InvalidTokenException as a generic 500 instead of the 401 here.
 * Pinning this to HIGHEST_PRECEDENCE guarantees it's always tried first, regardless.
 */
@RestControllerAdvice
@Order(Ordered.HIGHEST_PRECEDENCE)
public class AuthenticationExceptionAdvice {

    @ExceptionHandler(InvalidTokenException.class)
    public ResponseEntity<?> handleInvalidToken(InvalidTokenException ex) {
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                .body(Map.of("success", false, "message", "Authentication token is invalid or expired"));
    }

    /**
     * 400 for a request body that fails Bean Validation (@Valid). Same {@code success/message} shape as the
     * other error responses, plus an {@code errors} map of field -> message. When exactly one field is wrong
     * its own message is the top-level {@code message} (so a client that only shows {@code message} still
     * says what to fix); otherwise it is the generic "Validation failed".
     */
    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<?> handleValidation(MethodArgumentNotValidException ex) {
        Map<String, String> fieldErrors = new java.util.LinkedHashMap<>();
        ex.getBindingResult().getFieldErrors().forEach(fe ->
                fieldErrors.putIfAbsent(fe.getField(), fe.getDefaultMessage() != null ? fe.getDefaultMessage() : "invalid"));
        String message = fieldErrors.size() == 1 ? fieldErrors.values().iterator().next() : "Validation failed";
        java.util.List<PasswordViolation> violations = PasswordViolations.of(ex);
        Map<String, Object> body = new java.util.LinkedHashMap<>(Map.of("success", false, "message", message, "errors", fieldErrors));
        if (!violations.isEmpty()) body.put("violations", violations);
        return ResponseEntity.badRequest().body(body);
    }

    /** 400 for a new password that breaks the {@link dev.tsk.auth.core.password.PasswordPolicy}, with each rule's code. */
    @ExceptionHandler(PasswordPolicyException.class)
    public ResponseEntity<?> handlePasswordPolicy(PasswordPolicyException ex) {
        return ResponseEntity.badRequest().body(Map.of(
                "success", false,
                "message", ex.getMessage(),
                "errors", Map.of("password", ex.getMessage()),
                "violations", ex.getViolations()));
    }
}
