package dev.tsk.auth.autoconfigure.security;

import dev.tsk.auth.spring.authorize.PermissionDeniedException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Turns an authorization denial into a useful, safe response (ISSUE-11) instead of Spring Security's
 * bare 403.
 *
 * <pre>
 * 403 {"success":false, "code":"ACCESS_DENIED", "message":"You do not have permission to perform this action.",
 *      "permission":"identity:role-assign", "requestId":"4f0c..."}
 * </pre>
 *
 * <ul>
 *   <li><b>code</b> is a stable, machine-readable value clients can switch on.</li>
 *   <li><b>permission</b> is the permission that was required (only for {@code @Authorize} denials) — it
 *       tells the client what is missing and reveals nothing about the decision.</li>
 *   <li><b>requestId</b> ties the response to the server-side log line that holds the real reason; it is
 *       also sent as the {@code X-Request-Id} header. A well-formed incoming {@code X-Request-Id} is reused
 *       so the id matches the caller's own tracing; anything else is replaced.</li>
 *   <li>The policy engine's <b>reason code is logged, never returned</b>: it can expose policy structure
 *       or whether a resource exists, which would turn a 403 into an oracle.</li>
 *   <li>No authenticated principal (or an anonymous one) is a 401, not a 403 — "who are you?" and "you may
 *       not" must stay distinguishable.</li>
 * </ul>
 *
 * Same global-precedence reasoning as {@link AuthenticationExceptionAdvice}.
 */
@RestControllerAdvice
@Order(Ordered.HIGHEST_PRECEDENCE)
public class AuthorizationExceptionAdvice {

    public static final String REQUEST_ID_HEADER = dev.tsk.auth.core.api.RequestIds.HEADER;
    /** The request attribute that holds the id of the request once one has been worked out. */
    public static final String REQUEST_ID_ATTRIBUTE = dev.tsk.auth.core.api.RequestIds.ATTRIBUTE;
    public static final String CODE_ACCESS_DENIED = "ACCESS_DENIED";
    public static final String CODE_AUTHENTICATION_REQUIRED = "AUTHENTICATION_REQUIRED";
    public static final String CODE_EMAIL_NOT_VERIFIED = "EMAIL_NOT_VERIFIED";

    private static final Logger log = LoggerFactory.getLogger(AuthorizationExceptionAdvice.class);
    private static final Pattern SAFE_REQUEST_ID = Pattern.compile("^[A-Za-z0-9._-]{1,64}$");

    // Optional: where a refusal is recorded (ACCESS_DENIED) and how the client address is worked out.
    private dev.tsk.auth.core.port.AuthEventPublisher events;
    private ClientIpExtractor ipExtractor;

    public void setEventPublisher(dev.tsk.auth.core.port.AuthEventPublisher events) { this.events = events; }
    public void setIpExtractor(ClientIpExtractor ipExtractor) { this.ipExtractor = ipExtractor; }

    @ExceptionHandler(AccessDeniedException.class)
    public ResponseEntity<Map<String, Object>> handleAccessDenied(AccessDeniedException ex,
                                                                  HttpServletRequest request,
                                                                  HttpServletResponse response) {
        String requestId = requestId(request);
        response.setHeader(REQUEST_ID_HEADER, requestId);

        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        boolean authenticated = auth != null && auth.isAuthenticated() && !(auth instanceof AnonymousAuthenticationToken);
        if (!authenticated) {
            log.info("[tsk-auth] Authentication required requestId={} {} {}", requestId, request.getMethod(), request.getRequestURI());
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(body(
                    CODE_AUTHENTICATION_REQUIRED, "Authentication is required.", null, requestId));
        }

        String permission = null;
        String reason = "n/a";
        if (ex instanceof PermissionDeniedException denied) {
            permission = denied.permission();
            reason = denied.reasonCode();
        }
        // The real reason lives only here, joined to the client's response by requestId.
        log.info("[tsk-auth] Access denied requestId={} principal={} {} {} permission={} reason={}",
                requestId, auth.getName(), request.getMethod(), request.getRequestURI(), permission, reason);

        // The audit trail (administrators only) keeps what the client is not told: the engine's reason, joined by requestId.
        Map<String, String> meta = new LinkedHashMap<>();
        meta.put("requestId", requestId);
        meta.put("method", request.getMethod());
        meta.put("path", request.getRequestURI());
        if (permission != null) meta.put("permission", permission);
        meta.put("reason", reason);
        dev.tsk.auth.autoconfigure.event.EventPublishing.publish(events, ipExtractor, request,
                dev.tsk.auth.core.port.AuthEventPublisher.EventType.ACCESS_DENIED, auth.getName(), "local", false, meta);

        return ResponseEntity.status(HttpStatus.FORBIDDEN).body(body(
                CODE_ACCESS_DENIED, "You do not have permission to perform this action.", permission, requestId));
    }

    /** 403 EMAIL_NOT_VERIFIED: the deployment requires a verified email and this user's token says it is not. */
    @ExceptionHandler(EmailNotVerifiedException.class)
    public ResponseEntity<Map<String, Object>> handleEmailNotVerified(HttpServletRequest request,
                                                                      HttpServletResponse response) {
        String requestId = requestId(request);
        response.setHeader(REQUEST_ID_HEADER, requestId);
        return ResponseEntity.status(HttpStatus.FORBIDDEN).body(body(CODE_EMAIL_NOT_VERIFIED,
                "Please verify your email address to continue.", null, requestId));
    }

    private static Map<String, Object> body(String code, String message, String permission, String requestId) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("success", false);
        body.put("code", code);
        body.put("message", message);
        if (permission != null) body.put("permission", permission);
        body.put("requestId", requestId);
        return body;
    }


    /** Shared id assigner; Spring replaces the default with the configured bean. */
    private dev.tsk.auth.core.id.IdAssigner ids = dev.tsk.auth.core.id.IdAssigner.withDefaults();

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setIds(dev.tsk.auth.core.id.IdAssigner ids) { this.ids = ids; }

    private String requestId(HttpServletRequest request) {
        // the audit trail names the same id for this request (see RequestAuditCaller), so the id a client is shown
        // finds its audit entries
        Object existing = request.getAttribute(REQUEST_ID_ATTRIBUTE);
        if (existing instanceof String id) return id;
        String incoming = request.getHeader(REQUEST_ID_HEADER);
        String id = incoming != null && SAFE_REQUEST_ID.matcher(incoming).matches()
                ? incoming : ids.generator().generate(dev.tsk.auth.core.id.IdSpecs.REQUEST);
        request.setAttribute(REQUEST_ID_ATTRIBUTE, id);
        return id;
    }
}
