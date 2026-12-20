package dev.tsk.auth.autoconfigure.security;

import dev.tsk.auth.core.port.TokenService;
import io.jsonwebtoken.JwtException;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.servlet.HandlerExceptionResolver;

import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * Validates JWT Bearer tokens on every request and populates the
 * Spring SecurityContext with the resolved user identity.
 *
 * Without this filter, Principal is always null on authenticated endpoints
 * like /v1/auth/accounts/{id} and /v1/auth/sessions.
 *
 * Flow:
 *   Authorization: Bearer <accessToken>
 *     → validateAccessToken()   ← verifies RSA signature + expiry + token_use=access
 *     → extract sub (userId) + role
 *     → set UsernamePasswordAuthenticationToken in SecurityContext
 *     → downstream controller receives Principal.getName() == userId
 *
 * A present-but-invalid/expired token is rejected immediately with 401 (via
 * InvalidTokenException -> HandlerExceptionResolver -> a global @RestControllerAdvice),
 * rather than Spring Security's default 403 fallback for unauthenticated requests.
 * A missing Authorization header is not this filter's concern — it falls through
 * unauthenticated, and whether that's allowed is decided by the URL authorization rules.
 */
public class JwtAuthFilter extends OncePerRequestFilter {

    private static final Logger log = LoggerFactory.getLogger(JwtAuthFilter.class);

    private final TokenService tokenService;
    private final HandlerExceptionResolver handlerExceptionResolver;

    private final VerifiedEmailPolicy verifiedEmailPolicy;
    private final TokenCutoffPolicy tokenCutoffPolicy;

    public JwtAuthFilter(TokenService tokenService, HandlerExceptionResolver handlerExceptionResolver) {
        this(tokenService, handlerExceptionResolver, VerifiedEmailPolicy.off());
    }

    public JwtAuthFilter(TokenService tokenService, HandlerExceptionResolver handlerExceptionResolver,
                         VerifiedEmailPolicy verifiedEmailPolicy) {
        this(tokenService, handlerExceptionResolver, verifiedEmailPolicy, TokenCutoffPolicy.off());
    }

    public JwtAuthFilter(TokenService tokenService, HandlerExceptionResolver handlerExceptionResolver,
                         VerifiedEmailPolicy verifiedEmailPolicy, TokenCutoffPolicy tokenCutoffPolicy) {
        this.tokenService = tokenService;
        this.handlerExceptionResolver = handlerExceptionResolver;
        this.verifiedEmailPolicy = verifiedEmailPolicy != null ? verifiedEmailPolicy : VerifiedEmailPolicy.off();
        this.tokenCutoffPolicy = tokenCutoffPolicy != null ? tokenCutoffPolicy : TokenCutoffPolicy.off();
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain chain) throws ServletException, IOException {
        String header = request.getHeader("Authorization");

        if (header != null && header.startsWith("Bearer ") && !isApiKey(header.substring(7).strip())) {
            String token = header.substring(7).strip();
            try {
                Map<String, Object> claims = tokenService.validateAccessToken(token);

                String userId = (String) claims.get("sub");

                // Tokens issued before the user's cutoff (set when something makes every live token untrustworthy,
                // such as an email change) are void. Machine tokens have no user and are not affected.
                if (!"client_credentials".equals(claims.get("grant_type")) && tokenCutoffPolicy.isVoid(userId, claims.get("iat"))) {
                    throw new JwtException("Token has been revoked");
                }

                // Strict mode (tsk.auth.security.require-verified-email): refuse before authenticating anyone
                // whose token says the email is unverified, except on the paths needed to get verified.
                if (verifiedEmailPolicy.blocks(request.getMethod(), pathWithinApp(request), claims)) {
                    log.debug("[tsk-auth] Unverified email refused for user {}", userId);
                    handlerExceptionResolver.resolveException(request, response, null, new EmailNotVerifiedException());
                    return;
                }

                if (userId != null && SecurityContextHolder.getContext().getAuthentication() == null) {

                    String role = (String) claims.get("role");
                    @SuppressWarnings("unchecked")
                    List<String> roles = (List<String>) claims.get("roles");
                    @SuppressWarnings("unchecked")
                    List<String> permissions = (List<String>) claims.getOrDefault("permissions", List.of());

                    List<GrantedAuthority> authorities = new java.util.ArrayList<>();
                    // Roles → ROLE_* so hasRole('ADMIN') works, one authority per global role the
                    // user holds. Falls back to the singular "role" claim for tokens issued by
                    // paths that don't populate "roles" (e.g. m2m client-credentials tokens).
                    if (roles != null && !roles.isEmpty()) {
                        for (String r : roles) {
                            if (r != null && !r.isBlank()) authorities.add(new SimpleGrantedAuthority("ROLE_" + r));
                        }
                    } else if (role != null && !role.isBlank()) {
                        authorities.add(new SimpleGrantedAuthority("ROLE_" + role));
                    }
                    // Permissions → plain authority so hasAuthority('USER_DELETE') works
                    for (String p : permissions) authorities.add(new SimpleGrantedAuthority(p));
                    // Verified contact details travel in the token (email_verified / phone_number_verified, the
                    // same claim names Cognito, Okta and Google use) so an app can gate on them with no extra
                    // lookup: hasAuthority('EMAIL_VERIFIED'). A token minted before verification keeps its old value
                    // until the next refresh.
                    if (Boolean.TRUE.equals(claims.get("email_verified"))) authorities.add(new SimpleGrantedAuthority("EMAIL_VERIFIED"));
                    if (Boolean.TRUE.equals(claims.get("phone_number_verified"))) authorities.add(new SimpleGrantedAuthority("PHONE_VERIFIED"));

                    UsernamePasswordAuthenticationToken auth =
                            new UsernamePasswordAuthenticationToken(userId, null, authorities);
                    auth.setDetails(new TskAuthDetails(request, claims.get("sid") instanceof String sid ? sid : null));

                    SecurityContextHolder.getContext().setAuthentication(auth);
                }
            } catch (JwtException | IllegalArgumentException e) {
                // Expired or tampered token — reject as 401 now, via Spring's own
                // exception-resolution machinery, instead of continuing unauthenticated
                // and letting Spring Security's default entry point return 403.
                log.debug("[tsk-auth] JWT validation failed: {}", e.getMessage());
                handlerExceptionResolver.resolveException(request, response, null,
                        new InvalidTokenException(e.getMessage(), e));
                return;
            }
        }

        chain.doFilter(request, response);
    }

    /**
     * The prefix of an API key (auth-provider-m2m). This filter runs before the API-key filter, so a key sent as
     * {@code Authorization: Bearer tsk_ak_...} would be parsed as a JWT here and answered 401; it is left for the
     * API-key filter, and without that module it simply stays unauthenticated (a 401 from the entry point).
     */
    private static final String API_KEY_PREFIX = "tsk_ak_";

    private static boolean isApiKey(String bearerValue) {
        return bearerValue.startsWith(API_KEY_PREFIX);
    }

    private static String pathWithinApp(HttpServletRequest request) {
        String uri = request.getRequestURI();
        if (uri == null) return null;
        String ctx = request.getContextPath();
        return ctx != null && !ctx.isEmpty() && uri.startsWith(ctx) ? uri.substring(ctx.length()) : uri;
    }
}
