package dev.tsk.sample.agent.config;

import dev.tsk.auth.spring.authorize.PermissionDeniedException;
import dev.tsk.sample.agent.AgentService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Turns failures into the same JSON shape the auth service uses.
 *
 * <p><b>Why this class exists:</b> the library's ready-made handler for {@code @Authorize} denials lives in the full
 * starter ({@code auth-autoconfigure}), which a downstream service does not include. Without a handler like this one,
 * a denied call returns an empty {@code 403}. Handling {@link PermissionDeniedException} gives the caller a stable
 * {@code code}, the missing {@code permission} and a {@code requestId}, while the real reason stays out of the
 * response (it would reveal whether a resource exists) and goes to the log under the same id.
 */
@RestControllerAdvice
public class ApiExceptionAdvice {

    private static final Logger log = LoggerFactory.getLogger(ApiExceptionAdvice.class);
    private static final Pattern SAFE_REQUEST_ID = Pattern.compile("^[A-Za-z0-9._-]{1,64}$");

    @ExceptionHandler(PermissionDeniedException.class)
    ResponseEntity<Map<String, Object>> permissionDenied(PermissionDeniedException ex, HttpServletRequest request,
                                                         HttpServletResponse response) {
        String requestId = requestId(request, response);
        log.info("[sample] Access denied requestId={} principal={} {} {} permission={} reason={}",
                requestId, principal(), request.getMethod(), request.getRequestURI(), ex.permission(), ex.reasonCode());
        Map<String, Object> body = body("ACCESS_DENIED", "You do not have permission to perform this action.");
        body.put("permission", ex.permission());
        body.put("requestId", requestId);
        return ResponseEntity.status(HttpStatus.FORBIDDEN).body(body);
    }

    @ExceptionHandler(AccessDeniedException.class)
    ResponseEntity<Map<String, Object>> accessDenied(AccessDeniedException ex, HttpServletRequest request,
                                                     HttpServletResponse response) {
        String requestId = requestId(request, response);
        log.info("[sample] Access denied requestId={} principal={} {} {}: {}",
                requestId, principal(), request.getMethod(), request.getRequestURI(), ex.getMessage());
        Map<String, Object> body = body("ACCESS_DENIED", "You do not have permission to perform this action.");
        body.put("requestId", requestId);
        return ResponseEntity.status(HttpStatus.FORBIDDEN).body(body);
    }

    @ExceptionHandler(AgentService.AgentNotFoundException.class)
    ResponseEntity<Map<String, Object>> notFound(AgentService.AgentNotFoundException ex) {
        return ResponseEntity.status(HttpStatus.NOT_FOUND).body(body("NOT_FOUND", "Agent not found."));
    }

    @ExceptionHandler(AgentService.BadRequestException.class)
    ResponseEntity<Map<String, Object>> badRequest(AgentService.BadRequestException ex) {
        return ResponseEntity.badRequest().body(body("BAD_REQUEST", ex.getMessage()));
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)
    ResponseEntity<Map<String, Object>> invalid(MethodArgumentNotValidException ex) {
        Map<String, String> errors = new LinkedHashMap<>();
        ex.getBindingResult().getFieldErrors().forEach(f -> errors.putIfAbsent(f.getField(), f.getDefaultMessage()));
        Map<String, Object> body = body("VALIDATION_FAILED", "Validation failed");
        body.put("errors", errors);
        return ResponseEntity.badRequest().body(body);
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    ResponseEntity<Map<String, Object>> unreadable(HttpMessageNotReadableException ex) {
        return ResponseEntity.badRequest().body(body("BAD_REQUEST", "The request body is missing or is not valid JSON."));
    }

    private static Map<String, Object> body(String code, String message) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("success", false);
        body.put("code", code);
        body.put("message", message);
        return body;
    }

    /** Reuses a well-formed incoming id so it matches the caller's own tracing; otherwise makes a new one. */
    private static String requestId(HttpServletRequest request, HttpServletResponse response) {
        String incoming = request.getHeader("X-Request-Id");
        String id = incoming != null && SAFE_REQUEST_ID.matcher(incoming).matches()
                ? incoming
                : UUID.randomUUID().toString().replace("-", "");
        response.setHeader("X-Request-Id", id);
        return id;
    }

    private static String principal() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        return auth == null ? "anonymous" : auth.getName();
    }
}
