package dev.tsk.auth.gateway;

import org.junit.jupiter.api.Test;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * A caller must never be able to hand a downstream service an identity: the headers it trusts are removed from every
 * request, including those on routes that do not use the TskAuthJwt filter.
 */
class StripIdentityHeadersGlobalFilterTest {

    private final GatewayAuthProperties props = new GatewayAuthProperties();
    private final StripIdentityHeadersGlobalFilter filter = new StripIdentityHeadersGlobalFilter(props);

    private ServerWebExchange run(MockServerHttpRequest.BaseBuilder<?> request) {
        AtomicReference<ServerWebExchange> seen = new AtomicReference<>();
        GatewayFilterChain chain = exchange -> {
            seen.set(exchange);
            return Mono.empty();
        };
        filter.filter(MockServerWebExchange.from(request), chain).block();
        return seen.get();
    }

    @Test
    void forgedIdentityHeadersNeverReachTheServiceOnAnyRoute() {
        ServerWebExchange passed = run(MockServerHttpRequest.get("/public/thing")
                .header("X-User-Id", "u-victim")
                .header("X-User-Global-Roles", "OWNER")
                .header("X-User-Email-Verified", "true")
                .header("X-Other", "kept"));

        assertThat(passed.getRequest().getHeaders().toSingleValueMap()).doesNotContainKeys("X-User-Id", "X-User-Global-Roles", "X-User-Email-Verified");
        assertThat(passed.getRequest().getHeaders().getFirst("X-Other")).isEqualTo("kept");
    }

    @Test
    void aRequestWithoutThemIsUntouched() {
        ServerWebExchange passed = run(MockServerHttpRequest.get("/x").header("Authorization", "Bearer t"));

        assertThat(passed.getRequest().getHeaders().getFirst("Authorization")).isEqualTo("Bearer t");
    }

    @Test
    void itFollowsConfiguredHeaderNamesAndRunsBeforeEveryRouteFilter() {
        props.setUserIdHeader("X-Subject");
        ServerWebExchange passed = run(MockServerHttpRequest.get("/x").header("X-Subject", "u-victim").header("X-User-Id", "stays"));

        assertThat(passed.getRequest().getHeaders().toSingleValueMap()).doesNotContainKey("X-Subject");
        assertThat(passed.getRequest().getHeaders().getFirst("X-User-Id")).isEqualTo("stays");   // no longer the configured name
        assertThat(filter.getOrder()).isEqualTo(org.springframework.core.Ordered.HIGHEST_PRECEDENCE);
    }
}
