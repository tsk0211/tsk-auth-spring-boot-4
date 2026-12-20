package dev.tsk.payments.stripe;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.payments.spi.PaymentProviderException;
import dev.tsk.payments.spi.http.GatewayClient;
import dev.tsk.payments.spi.http.GatewayRequest;
import dev.tsk.payments.spi.http.GatewayResponse;

import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/** Calls Stripe's REST API (form-encoded) with the secret key. Error messages carry Stripe's error code only. */
class StripeClient {

    private final GatewayClient http;
    private final ObjectMapper json;
    private final String baseUrl;
    private final String apiKey;
    private final String apiVersion;

    StripeClient(GatewayClient http, ObjectMapper json, String baseUrl, String apiKey, String apiVersion) {
        this.http = http;
        this.json = json;
        this.baseUrl = baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
        this.apiKey = apiKey;
        this.apiVersion = apiVersion;
    }

    /** Creates with an idempotency key, so a retried create can never open a second session. */
    JsonNode create(String path, List<Map.Entry<String, String>> form, String idempotencyKey) {
        Map<String, String> headers = headers();
        headers.put("Idempotency-Key", idempotencyKey);
        return read(http.send(GatewayRequest.post(uri(path), headers, encode(form), "application/x-www-form-urlencoded")), true);
    }

    /** An update (form-encoded POST) with an idempotency key; a refusal is thrown like any other call. */
    JsonNode update(String path, List<Map.Entry<String, String>> form, String idempotencyKey) {
        Map<String, String> headers = headers();
        headers.put("Idempotency-Key", idempotencyKey);
        return read(http.send(GatewayRequest.post(uri(path), headers, encode(form), "application/x-www-form-urlencoded")), false);
    }

    /** A DELETE, returning the raw answer (cancelling a subscription that is already cancelled is refused). */
    GatewayResponse deleteRaw(String path) {
        return http.send(new GatewayRequest("DELETE", uri(path), headers(), null, null));
    }

    GatewayResponse postRaw(String path) {
        return http.send(GatewayRequest.post(uri(path), headers(), "", "application/x-www-form-urlencoded"));
    }

    JsonNode get(String path) {
        return read(http.send(GatewayRequest.get(uri(path), headers())), false);
    }

    JsonNode parse(String body) {
        try {
            return json.readTree(body == null || body.isBlank() ? "{}" : body);
        } catch (JsonProcessingException e) {
            throw new PaymentProviderException("stripe_unreadable_response", true, e);
        }
    }

    private JsonNode read(GatewayResponse response, boolean creating) {
        if (response.ok()) return parse(response.body());
        String code = null;
        try {
            JsonNode error = json.readTree(response.body() == null ? "{}" : response.body()).path("error");
            code = error.hasNonNull("code") ? error.get("code").asText() : error.path("type").asText(null);
        } catch (JsonProcessingException ignored) {
            // no readable error code
        }
        throw new PaymentProviderException("stripe_" + response.status() + (code == null ? "" : "_" + code),
                creating && response.status() >= 500);
    }

    private static String encode(List<Map.Entry<String, String>> form) {
        return form.stream().filter(e -> e.getValue() != null)
                .map(e -> URLEncoder.encode(e.getKey(), StandardCharsets.UTF_8) + "=" + URLEncoder.encode(e.getValue(), StandardCharsets.UTF_8))
                .collect(Collectors.joining("&"));
    }

    private URI uri(String path) {
        return URI.create(baseUrl + path);
    }

    private Map<String, String> headers() {
        Map<String, String> headers = new HashMap<>();
        headers.put("Authorization", "Bearer " + apiKey);
        headers.put("Accept", "application/json");
        if (apiVersion != null && !apiVersion.isBlank()) headers.put("Stripe-Version", apiVersion);
        return headers;
    }
}
