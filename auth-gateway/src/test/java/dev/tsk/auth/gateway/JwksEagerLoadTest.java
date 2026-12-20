package dev.tsk.auth.gateway;

import com.sun.net.httpserver.HttpServer;
import dev.tsk.auth.core.port.TokenService;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** With a JWKS URL the gateway loads the keys at start-up and wires the filter; it never signs anything itself. */
class JwksEagerLoadTest {

    private static final String JWKS = """
            {"keys":[{"kty":"RSA","kid":"k1","e":"AQAB","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"}]}
            """;

    private static HttpServer serve() throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/jwks", exchange -> {
            byte[] body = JWKS.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream out = exchange.getResponseBody()) { out.write(body); }
        });
        server.start();
        return server;
    }

    private static String url(HttpServer server) {
        return "http://127.0.0.1:" + server.getAddress().getPort() + "/jwks";
    }

    @Test
    void theKeysAreLoadedAtStartUpAndThereIsNothingToSignWith() throws Exception {
        HttpServer server = serve();
        try {
            JwksRemoteKeyProvider keys = new JwksRemoteKeyProvider(url(server), 3600);
            assertThat(keys.allPublicKeysFor("ACCESS")).containsOnlyKeys("k1");
            assertThat(keys.keyTypeFor("k1")).isEqualTo("ACCESS");
            assertThat(keys.activeKidFor("ACCESS")).isNull();
            assertThatThrownBy(() -> keys.privateKeyFor("k1")).isInstanceOf(UnsupportedOperationException.class);
            assertThatThrownBy(() -> keys.aesKeyFor("k1")).isInstanceOf(UnsupportedOperationException.class);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void aJwksUrlWiresTheWholeGatewayAndTheHeaderStripCanBeTurnedOff() throws Exception {
        HttpServer server = serve();
        try {
            ApplicationContextRunner runner = new ApplicationContextRunner()
                    .withConfiguration(AutoConfigurations.of(TskAuthGatewayAutoConfiguration.class))
                    .withPropertyValues("tsk.auth.gateway.jwks-url=" + url(server));
            runner.run(ctx -> {
                assertThat(ctx).hasNotFailed();
                assertThat(ctx).hasSingleBean(JwksRemoteKeyProvider.class).hasSingleBean(TokenService.class)
                        .hasSingleBean(TskAuthJwtGatewayFilterFactory.class).hasSingleBean(StripIdentityHeadersGlobalFilter.class);
            });
            runner.withPropertyValues("tsk.auth.gateway.strip-identity-headers=false")
                    .run(ctx -> assertThat(ctx).doesNotHaveBean(StripIdentityHeadersGlobalFilter.class)
                            .getBean(GatewayAuthProperties.class).extracting(GatewayAuthProperties::isStripIdentityHeaders)
                            .isEqualTo(false));
        } finally {
            server.stop(0);
        }
    }
}
