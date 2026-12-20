package dev.tsk.auth.gateway;

import dev.tsk.auth.core.port.TokenService;
import org.junit.jupiter.api.Test;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/** The gateway tells downstream services whether the user's email is verified, and never believes a caller who says so. */
class GatewayVerifiedHeaderTest {

    private final TokenService tokens = mock(TokenService.class);
    private final GatewayAuthProperties props = new GatewayAuthProperties();
    private final TskAuthJwtGatewayFilterFactory factory = new TskAuthJwtGatewayFilterFactory(tokens, props);

    private ServerWebExchange run(Map<String, Object> claims, String forgedHeader) {
        when(tokens.validateAccessToken(any())).thenReturn(claims);
        MockServerHttpRequest.BaseBuilder<?> request = MockServerHttpRequest.get("/orders").header("Authorization", "Bearer t");
        if (forgedHeader != null) request.header(props.getEmailVerifiedHeader(), forgedHeader);
        AtomicReference<ServerWebExchange> seen = new AtomicReference<>();
        GatewayFilterChain chain = e -> { seen.set(e); return Mono.empty(); };
        factory.apply(new TskAuthJwtGatewayFilterFactory.Config()).filter(MockServerWebExchange.from(request), chain).block();
        return seen.get();
    }

    private static Map<String, Object> claims(Object verified) {
        Map<String, Object> c = new HashMap<>();
        c.put("sub", "u1");
        c.put("roles", List.of("USER"));
        if (verified != null) c.put("email_verified", verified);
        return c;
    }

    @Test
    void theDefaultHeaderName() {
        assertThat(props.getEmailVerifiedHeader()).isEqualTo("X-User-Email-Verified");
    }

    @Test
    void aVerifiedUserIsForwardedAsTrue() {
        assertThat(run(claims(true), null).getRequest().getHeaders().get("X-User-Email-Verified")).containsExactly("true");
    }

    @Test
    void anUnverifiedMissingOrNonBooleanClaimIsForwardedAsFalse() {
        for (Object v : new Object[]{false, null, "true", 1}) {
            assertThat(run(claims(v), null).getRequest().getHeaders().get("X-User-Email-Verified")).as(String.valueOf(v)).containsExactly("false");
        }
    }

    @Test
    void aCallerSuppliedValueIsReplacedNotTrusted() {
        var headers = run(claims(false), "true").getRequest().getHeaders();
        assertThat(headers.get("X-User-Email-Verified")).containsExactly("false");
    }

    @Test
    void theHeaderNameIsConfigurable() {
        props.setEmailVerifiedHeader("X-Verified");
        assertThat(run(claims(true), null).getRequest().getHeaders().get("X-Verified")).containsExactly("true");
    }
}
