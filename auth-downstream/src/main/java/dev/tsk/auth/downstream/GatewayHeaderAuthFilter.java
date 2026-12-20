package dev.tsk.auth.downstream;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Trusts X-User-Id / X-User-Global-Roles headers injected by the API Gateway after RSA JWT
 * validation. Never re-validates the token; never falls back to HMAC.
 *
 * Only sets coarse {@code ROLE_*} authorities from the GLOBAL-scope roles the gateway forwarded —
 * this filter deliberately does NOT expand roles into permissions locally: resource-scoped access
 * is never pushed through gateway headers at all (see {@code TskAuthJwtGatewayFilterFactory} in
 * auth-gateway), so a downstream service that needs real, resource-scoped decisions wires up its
 * own {@code PolicyEngine} (auth-spring + a persistence adapter) and uses {@code @Authorize}
 * against locally-queried {@code RelationshipPort}/{@code RolePermissionPort} data, rather than
 * trusting anything from a header for that.
 */
public class GatewayHeaderAuthFilter extends OncePerRequestFilter {

    private static final String USER_ID_HEADER          = "X-User-Id";
    private static final String USER_GLOBAL_ROLES_HEADER = "X-User-Global-Roles";

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain) throws ServletException, IOException {

        String userId = request.getHeader(USER_ID_HEADER);
        if (userId == null || userId.isBlank()) {
            filterChain.doFilter(request, response);
            return;
        }

        List<String> globalRoles = parseCommaSeparated(request.getHeader(USER_GLOBAL_ROLES_HEADER));
        String primaryRole = globalRoles.isEmpty() ? null : globalRoles.get(0);

        var principal = new JwtAuthenticatedUser(userId, null, primaryRole, List.of(),
                buildAuthorities(globalRoles));

        var authentication = new UsernamePasswordAuthenticationToken(
                principal, null, principal.authorities());
        authentication.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));
        SecurityContextHolder.getContext().setAuthentication(authentication);

        filterChain.doFilter(request, response);
    }

    private List<String> parseCommaSeparated(String header) {
        if (header == null || header.isBlank()) return List.of();
        return Arrays.stream(header.split(","))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .toList();
    }

    private Set<SimpleGrantedAuthority> buildAuthorities(List<String> globalRoles) {
        Set<SimpleGrantedAuthority> authorities = new LinkedHashSet<>();
        globalRoles.forEach(role -> authorities.add(new SimpleGrantedAuthority("ROLE_" + role)));
        return authorities;
    }
}
