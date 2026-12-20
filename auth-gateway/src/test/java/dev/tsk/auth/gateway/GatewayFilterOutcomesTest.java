package dev.tsk.auth.gateway;

import dev.tsk.auth.core.port.TokenService;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.MalformedJwtException;
import org.junit.jupiter.api.Test;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.http.HttpStatus;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/** What the gateway does with each kind of request: passes it on with identity headers, or answers with an error. */
class GatewayFilterOutcomesTest {

    private final TokenService tokens = mock(TokenService.class);
    private final GatewayAuthProperties props = new GatewayAuthProperties();
    private final TskAuthJwtGatewayFilterFactory factory = new TskAuthJwtGatewayFilterFactory(tokens, props);
    private final AtomicReference<ServerWebExchange> forwarded = new AtomicReference<>();
    private final GatewayFilterChain chain = e -> { forwarded.set(e); return Mono.empty(); };

    private MockServerWebExchange run(MockServerHttpRequest request) {
        MockServerWebExchange exchange = MockServerWebExchange.from(request);
        factory.apply(new TskAuthJwtGatewayFilterFactory.Config()).filter(exchange, chain).block();
        return exchange;
    }

    private MockServerWebExchange bearer() {
        return run(MockServerHttpRequest.get("/orders").header("Authorization", "Bearer  tok ").build());
    }

    private static String body(MockServerWebExchange exchange) {
        return exchange.getResponse().getBodyAsString().block();
    }

    @Test
    void aPreflightPassesWithoutAToken() {
        run(MockServerHttpRequest.options("/orders").build());
        assertThat(forwarded.get()).isNotNull();
    }

    @Test
    void aMissingOrNonBearerTokenIsRefused() {
        MockServerWebExchange none = run(MockServerHttpRequest.get("/orders").build());
        assertThat(none.getResponse().getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(body(none)).contains("TOKEN_MISSING");
        assertThat(body(run(MockServerHttpRequest.get("/orders").header("Authorization", "Basic x").build())))
                .contains("TOKEN_MISSING");
        assertThat(forwarded.get()).isNull();
    }

    @Test
    void theOneRoleClaimIsForwardedWhenThereIsNoRolesList() {
        when(tokens.validateAccessToken("tok")).thenReturn(Map.of("sub", "u1", "role", "admin", "roles", List.of()));
        bearer();
        assertThat(forwarded.get().getRequest().getHeaders().getFirst("X-User-Global-Roles")).isEqualTo("admin");
        assertThat(forwarded.get().getRequest().getHeaders().getFirst("X-User-Id")).isEqualTo("u1");
    }

    @Test
    void aTokenWithoutRolesForwardsNoRolesHeader() {
        when(tokens.validateAccessToken("tok")).thenReturn(Map.of("sub", "u1"));
        bearer();
        assertThat(forwarded.get().getRequest().getHeaders().containsHeader("X-User-Global-Roles")).isFalse();
    }

    @Test
    void aTokenWithoutASubjectIsInvalid() {
        when(tokens.validateAccessToken("tok")).thenReturn(Map.of("sub", " "));
        assertThat(body(bearer())).contains("TOKEN_INVALID").contains("sub");
        when(tokens.validateAccessToken("tok")).thenReturn(Map.of());
        assertThat(body(bearer())).contains("TOKEN_INVALID");
        assertThat(forwarded.get()).isNull();
    }

    @Test
    void expiredBrokenAndFailingValidationEachGetTheirOwnAnswer() {
        when(tokens.validateAccessToken(any())).thenThrow(new ExpiredJwtException(null, null, "old"));
        assertThat(body(bearer())).contains("TOKEN_EXPIRED");

        TokenService broken = mock(TokenService.class);
        when(broken.validateAccessToken(any())).thenThrow(new MalformedJwtException("junk"));
        MockServerWebExchange invalid = MockServerWebExchange.from(MockServerHttpRequest.get("/").header("Authorization", "Bearer x").build());
        new TskAuthJwtGatewayFilterFactory(broken, props).apply(new TskAuthJwtGatewayFilterFactory.Config()).filter(invalid, chain).block();
        assertThat(body(invalid)).contains("TOKEN_INVALID");

        TokenService failing = mock(TokenService.class);
        when(failing.validateAccessToken(any())).thenThrow(new IllegalStateException("keys unavailable"));
        MockServerWebExchange error = MockServerWebExchange.from(MockServerHttpRequest.get("/").header("Authorization", "Bearer x").build());
        new TskAuthJwtGatewayFilterFactory(failing, props).apply(new TskAuthJwtGatewayFilterFactory.Config()).filter(error, chain).block();
        assertThat(error.getResponse().getStatusCode()).isEqualTo(HttpStatus.INTERNAL_SERVER_ERROR);
        assertThat(body(error)).contains("INTERNAL_ERROR");
    }
}
