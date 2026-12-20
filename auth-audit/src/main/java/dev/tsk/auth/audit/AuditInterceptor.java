package dev.tsk.auth.audit;

import dev.tsk.auth.core.audit.AuditCaller;
import dev.tsk.auth.core.id.IdAssigner;
import dev.tsk.auth.core.id.IdSpecs;
import dev.tsk.auth.core.port.AuditEventStore;
import dev.tsk.auth.audit.Audited;
import dev.tsk.auth.spring.authorize.Authorize;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.HandlerInterceptor;
import org.springframework.web.servlet.HandlerMapping;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Records endpoint calls in the audit trail, after the response is complete (so the outcome is known and the work is off the
 * critical path of the handler). What is recorded follows {@link Audited}; with no annotation a secured, mutating endpoint is
 * recorded and anything else is not (see {@code tsk.auth.audit.endpoints}).
 *
 * <p>Left out on purpose: the library's own controllers, which record dedicated events with the details of what changed;
 * refusals (401 and 403), which {@code ACCESS_DENIED} already records with the reason; and requests whose code recorded an
 * entry itself through {@code AuditTrail}.
 */
public class AuditInterceptor implements HandlerInterceptor {

    /** Which endpoints are recorded when they carry no {@link Audited}. */
    public enum Mode {
        /** Secured ({@code @Authorize}) endpoints that change something. The default. */
        SECURED_MUTATING,
        /** Only endpoints that carry {@link Audited}. */
        ANNOTATED,
        /** None, not even the annotated ones. */
        NONE;

        public static Mode parse(String value) {
            if (value == null) return SECURED_MUTATING;
            return switch (value.trim().toLowerCase(java.util.Locale.ROOT).replace('_', '-')) {
                case "annotated" -> ANNOTATED;
                case "none", "off" -> NONE;
                default -> SECURED_MUTATING;
            };
        }
    }

    private static final Logger log = LoggerFactory.getLogger(AuditInterceptor.class);
    private static final Set<String> MUTATING = Set.of("POST", "PUT", "PATCH", "DELETE");

    private record Plan(boolean audited, String action, String subjectType, String subjectName, String scopeName) {
        static final Plan SKIP = new Plan(false, null, null, null, null);
    }

    private final AsyncAuditWriter writer;
    private final AuditCaller.Source callers;
    private final Mode mode;
    private final Map<String, Plan> plans = new ConcurrentHashMap<>();
    private IdAssigner ids = IdAssigner.withDefaults();

    /** Controllers under this package prefix are the library's own and record dedicated events instead. */
    private final String libraryPrefix;

    public AuditInterceptor(AsyncAuditWriter writer, AuditCaller.Source callers, Mode mode) {
        this(writer, callers, mode, "dev.tsk.auth.");
    }

    public AuditInterceptor(AsyncAuditWriter writer, AuditCaller.Source callers, Mode mode, String libraryPrefix) {
        this.writer = writer;
        this.callers = callers;
        this.mode = mode;
        this.libraryPrefix = libraryPrefix;
    }

    public void setIds(IdAssigner ids) { this.ids = ids; }

    /** Tells the client the id this request's audit entries carry, so a support call can quote it. */
    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) {
        try {
            if (mode != Mode.NONE && handler instanceof HandlerMethod && response.getHeader("X-Request-Id") == null) {
                AuditCaller caller = callers.current();
                if (caller != null && caller.requestId() != null) response.setHeader("X-Request-Id", caller.requestId());
            }
        } catch (RuntimeException e) {
            log.debug("[tsk-auth/audit] Could not set X-Request-Id: {}", e.toString());
        }
        return true;
    }

    @Override
    public void afterCompletion(HttpServletRequest request, HttpServletResponse response, Object handler, Exception ex) {
        try {
            if (mode == Mode.NONE || !(handler instanceof HandlerMethod method)) return;
            Plan plan = plans.computeIfAbsent(request.getMethod() + " " + method.getMethod().toGenericString(),
                    key -> plan(method, request.getMethod()));
            if (!plan.audited() || request.getAttribute(QueuedAuditTrail.RECORDED_ATTRIBUTE) != null) return;
            int status = ex != null ? 500 : response.getStatus();
            if (status == 401 || status == 403) return;

            Object pattern = request.getAttribute(HandlerMapping.BEST_MATCHING_PATTERN_ATTRIBUTE);
            String path = pattern != null ? pattern.toString() : request.getRequestURI();
            @SuppressWarnings("unchecked")
            Map<String, String> pathVariables = (Map<String, String>) request.getAttribute(HandlerMapping.URI_TEMPLATE_VARIABLES_ATTRIBUTE);

            AuditCaller caller = callers.current();
            if (caller == null) caller = AuditCaller.NONE;
            boolean ok = status < 400;
            Map<String, String> meta = new LinkedHashMap<>();
            meta.put("method", request.getMethod());
            meta.put("path", path);
            meta.put("status", String.valueOf(status));
            writer.submit(new AuditEventStore.AuditEntry(ids.generator().generate(IdSpecs.EVENT), Instant.now(),
                    AuditEventStore.ACTION_TYPE, ok ? "INFO" : "WARN", caller.actorId(), null, caller.ipAddress(), caller.userAgent(),
                    ok, meta, caller.actorId(), caller.actorId() != null ? caller.actorType() : "SYSTEM",
                    plan.action() != null ? plan.action() : request.getMethod() + " " + path,
                    blankToNull(plan.subjectType()), value(plan.subjectName(), pathVariables, request),
                    value(plan.scopeName(), pathVariables, request), ok ? "SUCCESS" : "FAILED", caller.requestId(),
                    caller.sessionId(), java.util.List.of()));
        } catch (RuntimeException e) {
            log.error("[tsk-auth/audit] Could not record the call to {}: {}", request.getRequestURI(), e.toString());
        }
    }

    private Plan plan(HandlerMethod handler, String httpMethod) {
        Class<?> type = handler.getBeanType();
        Audited annotation = AnnotatedElementUtils.findMergedAnnotation(handler.getMethod(), Audited.class);
        if (annotation == null) annotation = AnnotatedElementUtils.findMergedAnnotation(type, Audited.class);
        if (annotation != null) {
            if (!annotation.enabled()) return Plan.SKIP;
            return new Plan(true, blankToNull(annotation.action()), annotation.subjectType(), annotation.subject(), annotation.scope());
        }
        // The library's own controllers record dedicated events (with what changed); recording the call again would only repeat them.
        if (mode != Mode.SECURED_MUTATING || type.getName().startsWith(libraryPrefix)) return Plan.SKIP;
        boolean secured = AnnotatedElementUtils.hasAnnotation(handler.getMethod(), Authorize.class)
                || AnnotatedElementUtils.hasAnnotation(type, Authorize.class);
        return secured && MUTATING.contains(httpMethod) ? new Plan(true, null, null, null, null) : Plan.SKIP;
    }

    private static String value(String name, Map<String, String> pathVariables, HttpServletRequest request) {
        if (name == null || name.isBlank()) return null;
        String fromPath = pathVariables != null ? pathVariables.get(name) : null;
        return fromPath != null ? fromPath : request.getParameter(name);
    }

    private static String blankToNull(String value) {
        return value == null || value.isBlank() ? null : value;
    }
}
