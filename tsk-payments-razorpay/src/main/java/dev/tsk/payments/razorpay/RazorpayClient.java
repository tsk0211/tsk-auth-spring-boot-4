package dev.tsk.payments.razorpay;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import dev.tsk.payments.spi.PaymentProviderException;
import dev.tsk.payments.spi.http.GatewayClient;
import dev.tsk.payments.spi.http.GatewayRequest;
import dev.tsk.payments.spi.http.GatewayResponse;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;

/** Calls Razorpay's REST API with basic auth. Error messages carry Razorpay's error code only, never a key or body. */
class RazorpayClient {

    private final GatewayClient http;
    private final ObjectMapper json;
    private final String baseUrl;
    private final String authorization;

    RazorpayClient(GatewayClient http, ObjectMapper json, String baseUrl, String keyId, String keySecret) {
        this.http = http;
        this.json = json;
        this.baseUrl = baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
        this.authorization = "Basic " + Base64.getEncoder()
                .encodeToString((keyId + ":" + keySecret).getBytes(StandardCharsets.UTF_8));
    }

    JsonNode post(String path, Object body) {
        return read(postRaw(path, body), true);
    }

    /** A PATCH with a JSON body (changing a subscription's plan). */
    JsonNode patch(String path, Object body) {
        try {
            return read(http.send(new GatewayRequest("PATCH", uri(path), headers(), json.writeValueAsString(body == null ? Map.of() : body),
                    "application/json")), false);
        } catch (JsonProcessingException e) {
            throw new PaymentProviderException("razorpay_request_not_serializable", false, e);
        }
    }

    JsonNode get(String path) {
        return read(http.send(GatewayRequest.get(uri(path), headers())), false);
    }

    /** Posts and returns the raw answer, for calls where a refusal is expected (closing an already closed order). */
    GatewayResponse postRaw(String path, Object body) {
        try {
            return http.send(GatewayRequest.post(uri(path), headers(), json.writeValueAsString(body == null ? Map.of() : body),
                    "application/json"));
        } catch (JsonProcessingException e) {
            throw new PaymentProviderException("razorpay_request_not_serializable", false, e);
        }
    }

    JsonNode parse(String body) {
        try {
            return json.readTree(body == null || body.isBlank() ? "{}" : body);
        } catch (JsonProcessingException e) {
            throw new PaymentProviderException("razorpay_unreadable_response", true, e);
        }
    }

    private JsonNode read(GatewayResponse response, boolean creating) {
        if (response.ok()) return parse(response.body());
        String code = errorCode(response.body());
        // A 5xx while creating leaves the outcome unknown; a 4xx is a clear refusal.
        boolean mayExist = creating && response.status() >= 500;
        throw new PaymentProviderException("razorpay_" + response.status() + (code == null ? "" : "_" + code), mayExist);
    }

    private String errorCode(String body) {
        try {
            JsonNode error = json.readTree(body == null ? "{}" : body).path("error").path("code");
            return error.isMissingNode() || error.isNull() ? null : error.asText();
        } catch (JsonProcessingException e) {
            return null;
        }
    }

    private URI uri(String path) {
        return URI.create(baseUrl + path);
    }

    private Map<String, String> headers() {
        return Map.of("Authorization", authorization, "Accept", "application/json");
    }
}
