package dev.tsk.auth.gateway;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.auth.core.port.TokenService;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.JwtException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.cloud.gateway.filter.GatewayFilter;
import org.springframework.cloud.gateway.filter.factory.AbstractGatewayFilterFactory;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.util.Map;

/**
 * Spring Cloud Gateway filter that validates tsk-auth JWT Bearer tokens and
 * injects X-User-Id / X-User-Global-Roles headers into the downstream request.
 *
 * The class name follows the Spring Cloud Gateway naming convention:
 * stripping the "GatewayFilterFactory" suffix gives the YAML filter name "TskAuthJwt".
 *
 * Registered automatically via TskAuthGatewayAutoConfiguration when
 * spring-cloud-starter-gateway is on the classpath.
 *
 * Usage in application.yml gateway routes:
 *   filters:
 *     - TskAuthJwt
 *
 * On valid token:  downstream receives X-User-Id and X-User-Global-Roles (comma-separated,
 *                   GLOBAL-scope roles only — resource-scoped access is never pushed through
 *                   gateway headers; downstream services with a PolicyEngine configured query
 *                   RelationshipPort/RolePermissionPort directly for those decisions).
 * On missing/invalid token:  returns 401 JSON error immediately.
 */
public class TskAuthJwtGatewayFilterFactory
        extends AbstractGatewayFilterFactory<TskAuthJwtGatewayFilterFactory.Config> {

    private static final Logger log = LoggerFactory.getLogger(TskAuthJwtGatewayFilterFactory.class);

    private final TokenService tokenService;
    private final GatewayAuthProperties props;
    private final ObjectMapper mapper = new ObjectMapper();

    public TskAuthJwtGatewayFilterFactory(TokenService tokenService, GatewayAuthProperties props) {
        super(Config.class);
        this.tokenService = tokenService;
        this.props = props;
    }

    @Override
    public GatewayFilter apply(Config config) {
        return (exchange, chain) -> {
            // CORS preflight — let it pass through; the browser never sends credentials on OPTIONS
            if (HttpMethod.OPTIONS.equals(exchange.getRequest().getMethod())) {
                return chain.filter(exchange);
            }

            String authHeader = exchange.getRequest().getHeaders().getFirst("Authorization");

            if (authHeader == null || !authHeader.startsWith("Bearer ")) {
                return errorResponse(exchange, HttpStatus.UNAUTHORIZED, "TOKEN_MISSING",
                        "Authorization: Bearer <token> header is required");
            }

            String token = authHeader.substring(7).strip();

            try {
                Map<String, Object> claims = tokenService.validateAccessToken(token);

                String userId = (String) claims.get("sub");
                if (userId == null || userId.isBlank()) {
                    return errorResponse(exchange, HttpStatus.UNAUTHORIZED, "TOKEN_INVALID",
                            "Token missing sub claim");
                }

                Object rolesClaim = claims.get("roles");
                String globalRoles;
                if (rolesClaim instanceof java.util.List<?> list && !list.isEmpty()) {
                    globalRoles = list.stream().map(String::valueOf)
                            .collect(java.util.stream.Collectors.joining(","));
                } else {
                    Object roleClaim = claims.get("role");
                    globalRoles = roleClaim != null ? String.valueOf(roleClaim) : "";
                }

                ServerHttpRequest.Builder requestBuilder = exchange.getRequest().mutate()
                        .headers(h -> {
                            // header() only appends; a caller-supplied value would otherwise
                            // ride along ahead of ours and win on downstream getHeader() lookups.
                            h.remove(props.getUserIdHeader());
                            h.remove(props.getUserGlobalRolesHeader());
                            h.remove(props.getEmailVerifiedHeader());
                        })
                        .header(props.getUserIdHeader(), userId)
                        .header(props.getEmailVerifiedHeader(), String.valueOf(Boolean.TRUE.equals(claims.get("email_verified"))));
                if (!globalRoles.isBlank()) {
                    requestBuilder.header(props.getUserGlobalRolesHeader(), globalRoles);
                }

                ServerHttpRequest mutated = requestBuilder.build();

                return chain.filter(exchange.mutate().request(mutated).build());

            } catch (ExpiredJwtException e) {
                return errorResponse(exchange, HttpStatus.UNAUTHORIZED, "TOKEN_EXPIRED", "Token has expired");
            } catch (JwtException e) {
                return errorResponse(exchange, HttpStatus.UNAUTHORIZED, "TOKEN_INVALID", "Invalid token");
            } catch (Exception e) {
                log.error("[tsk-auth] Unexpected error during gateway JWT validation", e);
                return errorResponse(exchange, HttpStatus.INTERNAL_SERVER_ERROR, "INTERNAL_ERROR", "Server error");
            }
        };
    }

    private Mono<Void> errorResponse(ServerWebExchange exchange, HttpStatus status, String code, String message) {
        exchange.getResponse().setStatusCode(status);
        exchange.getResponse().getHeaders().setContentType(MediaType.APPLICATION_JSON);
        try {
            byte[] bytes = mapper.writeValueAsBytes(Map.of(
                    "status", "error",
                    "code", code,
                    "message", message,
                    "timestamp", System.currentTimeMillis()
            ));
            DataBuffer buf = exchange.getResponse().bufferFactory().wrap(bytes);
            return exchange.getResponse().writeWith(Mono.just(buf));
        } catch (JsonProcessingException e) {
            return exchange.getResponse().setComplete();
        }
    }

    /** Per-route config — extend as needed (e.g. required role enforcement). */
    public static class Config {}
}
