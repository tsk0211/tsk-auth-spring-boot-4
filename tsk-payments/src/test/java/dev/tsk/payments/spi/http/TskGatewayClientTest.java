package dev.tsk.payments.spi.http;

import com.sun.net.httpserver.HttpServer;
import dev.tsk.payments.spi.PaymentProviderException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The gateway client sends exactly what it is given and turns network trouble into a provider error. */
class TskGatewayClientTest {

    private HttpServer server;
    private final List<String> seen = new ArrayList<>();
    private final TskGatewayClient client = new TskGatewayClient(Duration.ofSeconds(2), Duration.ofSeconds(2));

    @BeforeEach
    void start() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/orders", exchange -> {
            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            seen.add(exchange.getRequestMethod() + " " + exchange.getRequestHeaders().getFirst("Authorization") + " "
                    + exchange.getRequestHeaders().getFirst("Content-Type") + " " + body);
            byte[] out = "{\"id\":\"order_1\"}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(201, out.length);
            try (OutputStream o = exchange.getResponseBody()) { o.write(out); }
        });
        server.createContext("/moved", exchange -> {
            exchange.getResponseHeaders().add("Location", "/orders");
            exchange.sendResponseHeaders(302, -1);
            exchange.close();
        });
        server.start();
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    private URI at(String path) {
        return URI.create("http://127.0.0.1:" + server.getAddress().getPort() + path);
    }

    @Test
    void postsAndGetsWithTheGivenHeaders() {
        GatewayResponse created = client.send(GatewayRequest.post(at("/orders"), Map.of("Authorization", "Basic k"),
                "amount=500", "application/x-www-form-urlencoded"));
        assertThat(created.ok()).isTrue();
        assertThat(created.body()).contains("order_1");
        client.send(GatewayRequest.get(at("/orders"), null));
        client.send(GatewayRequest.post(at("/orders"), Map.of(), null, null));
        assertThat(seen).containsExactly("POST Basic k application/x-www-form-urlencoded amount=500", "GET null null ",
                "POST null null ");
    }

    @Test
    void redirectsAreNotFollowed() {
        GatewayResponse moved = client.send(GatewayRequest.get(at("/moved"), Map.of()));
        assertThat(moved.status()).isEqualTo(302);
        assertThat(moved.ok()).isFalse();
        assertThat(new GatewayResponse(199, "").ok()).isFalse();
        assertThat(seen).isEmpty();
    }

    @Test
    void networkTroubleBecomesAProviderError() {
        server.stop(0);
        assertThatThrownBy(() -> client.send(GatewayRequest.get(at("/orders"), Map.of())))
                .isInstanceOf(PaymentProviderException.class).hasMessageContaining("127.0.0.1");
        Thread.currentThread().interrupt();
        try {
            assertThatThrownBy(() -> client.send(GatewayRequest.get(URI.create("http://127.0.0.1:1/x"), Map.of())))
                    .isInstanceOf(PaymentProviderException.class);
        } finally {
            Thread.interrupted();
        }
    }
}
