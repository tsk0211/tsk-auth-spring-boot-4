package dev.tsk.auth.audit;

import dev.tsk.auth.spring.security.ApiKeyCallers;
import dev.tsk.auth.spring.security.SessionDetails;
import dev.tsk.auth.core.api.RequestIds;
import dev.tsk.auth.core.audit.AuditCaller;
import dev.tsk.auth.core.id.IdAssigner;
import dev.tsk.auth.core.id.IdSpecs;
import dev.tsk.auth.core.port.ClientIpResolver;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.util.Collections;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Who is calling, taken from the current request and security context. Runs on the request thread (a few attribute reads, no
 * I/O), which is what lets the audit entry be written later on another thread without losing the caller.
 */
public class RequestAuditCaller implements AuditCaller.Source {

    /** Request attribute holding the id of the request, so every entry of one request carries the same one. */
    public static final String REQUEST_ID_ATTRIBUTE = RequestIds.ATTRIBUTE;

    private static final Pattern SAFE_REQUEST_ID = Pattern.compile("[A-Za-z0-9._-]{1,64}");

    private final ClientIpResolver ipResolver;
    private IdAssigner ids = IdAssigner.withDefaults();

    public RequestAuditCaller(ClientIpResolver ipResolver) {
        this.ipResolver = ipResolver;
    }

    public void setIds(IdAssigner ids) { this.ids = ids; }

    @Override
    public AuditCaller current() {
        String actorId = null;
        String actorType = null;
        String sessionId = null;
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth != null && auth.isAuthenticated() && !(auth instanceof AnonymousAuthenticationToken) && auth.getName() != null) {
            actorId = auth.getName();
            actorType = ApiKeyCallers.is(auth) ? "API_KEY" : "USER";
            sessionId = auth.getDetails() instanceof SessionDetails details ? details.getSessionId() : null;
        }
        RequestAttributes attributes = RequestContextHolder.getRequestAttributes();
        if (attributes instanceof ServletRequestAttributes servlet) {
            HttpServletRequest request = servlet.getRequest();
            String ip = ipResolver != null
                    ? ipResolver.resolve(request.getRemoteAddr(), name -> {
                        List<String> values = Collections.list(request.getHeaders(name));
                        return values;
                    })
                    : request.getRemoteAddr();
            return new AuditCaller(actorId, actorType, ip, request.getHeader("User-Agent"), requestId(request), sessionId);
        }
        return new AuditCaller(actorId, actorType, null, null, null, sessionId);
    }

    private String requestId(HttpServletRequest request) {
        Object existing = request.getAttribute(REQUEST_ID_ATTRIBUTE);
        if (existing instanceof String id) return id;
        String incoming = request.getHeader(RequestIds.HEADER);
        String id = incoming != null && SAFE_REQUEST_ID.matcher(incoming).matches()
                ? incoming : ids.generator().generate(IdSpecs.REQUEST);
        request.setAttribute(REQUEST_ID_ATTRIBUTE, id);
        return id;
    }
}
