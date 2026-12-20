package dev.tsk.auth.gateway;

import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

/**
 * Removes the identity headers ({@code X-User-Id} and the others the downstream services trust) from <b>every</b> request that
 * enters the gateway, before any route filter runs.
 *
 * <p>The {@code TskAuthJwt} filter already replaces them on the routes it guards. A route <i>without</i> it (a public route, or
 * one someone forgot to add the filter to) used to pass a caller-supplied {@code X-User-Id} straight to the service behind it,
 * which would take it as the signed-in user. With this filter a header that the gateway did not set itself can never reach a
 * service. Switch off with {@code tsk.auth.gateway.strip-identity-headers=false} only if something else in front already does.
 */
public class StripIdentityHeadersGlobalFilter implements GlobalFilter, Ordered {

    private final GatewayAuthProperties props;

    public StripIdentityHeadersGlobalFilter(GatewayAuthProperties props) {
        this.props = props;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        ServerHttpRequest cleaned = exchange.getRequest().mutate().headers(headers -> {
            headers.remove(props.getUserIdHeader());
            headers.remove(props.getUserGlobalRolesHeader());
            headers.remove(props.getEmailVerifiedHeader());
        }).build();
        return chain.filter(exchange.mutate().request(cleaned).build());
    }

    /** First of all: before any route filter, including TskAuthJwt, which then sets the headers it vouches for. */
    @Override
    public int getOrder() {
        return Ordered.HIGHEST_PRECEDENCE;
    }
}
