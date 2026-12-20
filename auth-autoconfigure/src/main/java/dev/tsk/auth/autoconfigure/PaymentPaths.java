package dev.tsk.auth.autoconfigure;

import org.springframework.context.ApplicationContext;
import org.springframework.core.env.Environment;
import org.springframework.http.HttpMethod;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;

import java.util.List;

/**
 * The tsk-payments paths, read from the environment so tsk-auth has no compile dependency on tsk-payments. When
 * {@code tsk.payments.enabled=true} the payment endpoints join tsk-auth's security chain (signed-in users only) and
 * POST on the webhook path is open, because gateways sign webhooks instead of signing in.
 */
record PaymentPaths(boolean enabled, String basePath, String webhookPath) {

    static PaymentPaths from(ApplicationContext context) {
        return from(context == null ? null : context.getEnvironment());
    }

    static PaymentPaths from(Environment env) {
        if (env == null) return new PaymentPaths(false, "/tsk/payments", "/tsk/payments/webhook");
        return new PaymentPaths(env.getProperty("tsk.payments.enabled", Boolean.class, false),
                trim(env.getProperty("tsk.payments.base-path", "/tsk/payments")),
                trim(env.getProperty("tsk.payments.webhook.path", "/tsk/payments/webhook")));
    }

    List<String> matchers() {
        return enabled ? List.of(basePath + "/**", webhookPath + "/**") : List.of();
    }

    RequestMatcher[] webhookMatchers() {
        if (!enabled) return new RequestMatcher[] {request -> false};
        return new RequestMatcher[] {PathPatternRequestMatcher.withDefaults().matcher(HttpMethod.POST, webhookPath + "/*")};
    }

    private static String trim(String path) {
        String p = path == null || path.isBlank() ? "/" : path.trim();
        return p.endsWith("/") && p.length() > 1 ? p.substring(0, p.length() - 1) : p;
    }
}
