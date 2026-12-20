package dev.tsk.payments.spi.http;

import java.net.URI;
import java.util.Map;

/** One call to a gateway. {@code body} may be {@code null} for GET; {@code contentType} goes with a body. */
public record GatewayRequest(String method, URI uri, Map<String, String> headers, String body, String contentType) {

    public GatewayRequest {
        headers = headers == null ? Map.of() : Map.copyOf(headers);
    }

    public static GatewayRequest get(URI uri, Map<String, String> headers) {
        return new GatewayRequest("GET", uri, headers, null, null);
    }

    public static GatewayRequest post(URI uri, Map<String, String> headers, String body, String contentType) {
        return new GatewayRequest("POST", uri, headers, body == null ? "" : body, contentType);
    }
}
