package dev.tsk.auth.subscription.entitle;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.HandlerInterceptor;

import java.io.IOException;
import java.security.Principal;

/**
 * Checks {@link RequiresFeature} before a controller method runs. A request with no signed-in user is left to the
 * security chain, which decides whether the route needs one.
 */
public class TskFeatureInterceptor implements HandlerInterceptor {

    private final Entitlements entitlements;

    public TskFeatureInterceptor(Entitlements entitlements) {
        this.entitlements = entitlements;
    }

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) throws IOException {
        if (!(handler instanceof HandlerMethod method)) return true;
        RequiresFeature required = method.getMethodAnnotation(RequiresFeature.class);
        if (required == null) required = method.getBeanType().getAnnotation(RequiresFeature.class);
        Principal user = request.getUserPrincipal();
        if (required == null || user == null || entitlements.permits(user.getName(), required.value())) return true;
        response.setStatus(HttpServletResponse.SC_FORBIDDEN);
        response.setContentType("application/json");
        response.getWriter().write("{\"error\":\"feature_not_in_plan\",\"feature\":\"" + json(required.value()) + "\"}");
        return false;
    }

    private static String json(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }
}
