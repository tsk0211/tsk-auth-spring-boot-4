package dev.tsk.auth.provider.m2m;

import dev.tsk.auth.core.model.ApiKey;
import dev.tsk.auth.core.port.AuthEventPublisher;
import dev.tsk.auth.core.port.TskAuthFilter;
import dev.tsk.auth.core.port.AuthEventPublisher.AuthEvent;
import dev.tsk.auth.core.port.AuthEventPublisher.EventType;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;

/**
 * Intercepts requests carrying an API key and sets a SecurityContext authentication.
 *
 * Reads from (in priority order):
 *   1. Authorization: Bearer tsk_ak_...
 *   2. X-API-Key: tsk_ak_...
 *
 * Only activates when the value starts with "tsk_ak_" — other Bearer tokens
 * (JWTs) are left for the JWT filter to process.
 *
 * H-1 fix: publishes API_KEY_USED / LOGIN_FAILURE events via AuthEventPublisher
 * so API-key authentication appears in audit logs alongside other auth paths.
 */
public class ApiKeyAuthFilter extends OncePerRequestFilter implements TskAuthFilter {

    private static final String API_KEY_PREFIX = "tsk_ak_";
    private static final String HEADER_AUTH    = "Authorization";
    private static final String HEADER_API_KEY = "X-API-Key";
    private static final String BEARER_PREFIX  = "Bearer ";

    private final ApiKeyService      apiKeyService;
    private final AuthEventPublisher eventPublisher;
    private final ApiKeyRateMonitor  rateMonitor;
    private final dev.tsk.auth.core.port.VerifiedEmailGate verifiedEmailGate;   // null = keys are never refused for an unverified owner
    private final dev.tsk.auth.core.port.UserStore users;                       // null = the owner's account state is not checked

    public ApiKeyAuthFilter(ApiKeyService apiKeyService, AuthEventPublisher eventPublisher) {
        this(apiKeyService, eventPublisher, new ApiKeyRateMonitor());
    }

    public ApiKeyAuthFilter(ApiKeyService apiKeyService, AuthEventPublisher eventPublisher,
                            ApiKeyRateMonitor rateMonitor) {
        this(apiKeyService, eventPublisher, rateMonitor, null);
    }

    public ApiKeyAuthFilter(ApiKeyService apiKeyService, AuthEventPublisher eventPublisher,
                            ApiKeyRateMonitor rateMonitor, dev.tsk.auth.core.port.VerifiedEmailGate verifiedEmailGate) {
        this(apiKeyService, eventPublisher, rateMonitor, verifiedEmailGate, null);
    }

    /**
     * @param users when given, a key only authenticates while its owner's account is active: suspending or deleting a
     *              user revokes their sessions and tokens, and their keys must stop working with them
     */
    public ApiKeyAuthFilter(ApiKeyService apiKeyService, AuthEventPublisher eventPublisher,
                            ApiKeyRateMonitor rateMonitor, dev.tsk.auth.core.port.VerifiedEmailGate verifiedEmailGate,
                            dev.tsk.auth.core.port.UserStore users) {
        this.users = users;
        this.apiKeyService  = apiKeyService;
        this.eventPublisher = eventPublisher;
        this.rateMonitor    = rateMonitor;
        this.verifiedEmailGate = verifiedEmailGate;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain chain) throws ServletException, IOException {

        String rawKey = extractApiKey(request);

        if (rawKey != null && SecurityContextHolder.getContext().getAuthentication() == null) {
            String ip         = request.getRemoteAddr();
            String deviceInfo = request.getHeader("User-Agent");

            Optional<ApiKey> keyOpt = apiKeyService.validate(rawKey)
                    .filter(k -> ownerIsActive(k.getUserId()));
            if (keyOpt.isPresent()) {
                ApiKey key = keyOpt.get();
                // Strict mode (tsk.auth.security.require-verified-email) applies to a user's keys too: a key must not be
                // a way around the verification the user's own sign-in would need.
                if (verifiedEmailGate != null && verifiedEmailGate.blocks(key.getUserId(), request.getMethod(), pathWithinApp(request))) {
                    response.setStatus(403);
                    response.setContentType("application/json");
                    response.getWriter().write("{\"success\":false,\"code\":\"EMAIL_NOT_VERIFIED\","
                            + "\"message\":\"Please verify your email address to continue.\"}");
                    return;
                }
                // Every API-key principal carries at least one SCOPE_ authority — that is how @Authorize
                // recognises a key (and applies its scopes). No scopes stored = unrestricted (legacy keys);
                // an EMPTY list must not look like a normal user, so it gets a scope that matches nothing.
                List<SimpleGrantedAuthority> authorities = key.getScopes() == null
                        ? List.of(new SimpleGrantedAuthority("SCOPE_all"))
                        : key.getScopes().isEmpty()
                            ? List.of(new SimpleGrantedAuthority("SCOPE_none"))
                            : key.getScopes().stream()
                                  .map(s -> new SimpleGrantedAuthority("SCOPE_" + s))
                                  .collect(Collectors.toList());

                UsernamePasswordAuthenticationToken auth = new UsernamePasswordAuthenticationToken(
                        key.getUserId(), null, authorities);
                SecurityContextHolder.getContext().setAuthentication(auth);

                // Not LOGIN_SUCCESS: a key is used on every request, and consumers that treat LOGIN_SUCCESS as
                // "a person signed in" (new-device detection, login notifications) must not see API traffic.
                eventPublisher.publish(AuthEvent.of(EventType.API_KEY_USED,
                        key.getUserId(), "API_KEY", ip, deviceInfo, true, java.util.Map.of("keyId", key.getId())));

                rateMonitor.recordCall(key.getId()).ifPresent(callsThisMinute ->
                        eventPublisher.publish(AuthEvent.of(EventType.API_KEY_RATE_ANOMALY,
                                key.getUserId(), "API_KEY", ip, deviceInfo, true, java.util.Map.of(
                                        "keyId", key.getId(),
                                        "callsPerMinute", String.valueOf(callsThisMinute)))));
            } else {
                eventPublisher.publish(AuthEvent.of(EventType.LOGIN_FAILURE,
                        null, "API_KEY", ip, deviceInfo, false));
            }
        }

        chain.doFilter(request, response);
    }

    private boolean ownerIsActive(String userId) {
        if (users == null) return true;
        return users.findById(userId).map(dev.tsk.auth.core.model.BaseUser::isActive).orElse(false);
    }

    private static String pathWithinApp(HttpServletRequest request) {
        String uri = request.getRequestURI();
        if (uri == null) return null;
        String ctx = request.getContextPath();
        return ctx != null && !ctx.isEmpty() && uri.startsWith(ctx) ? uri.substring(ctx.length()) : uri;
    }

    private String extractApiKey(HttpServletRequest request) {
        String authHeader = request.getHeader(HEADER_AUTH);
        if (authHeader != null && authHeader.startsWith(BEARER_PREFIX)) {
            String token = authHeader.substring(BEARER_PREFIX.length()).trim();
            if (token.startsWith(API_KEY_PREFIX)) return token;
        }
        String apiKeyHeader = request.getHeader(HEADER_API_KEY);
        if (apiKeyHeader != null && apiKeyHeader.startsWith(API_KEY_PREFIX)) return apiKeyHeader;
        return null;
    }
}
