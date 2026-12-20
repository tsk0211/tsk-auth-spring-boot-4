package dev.tsk.payments.spi.http;

import dev.tsk.payments.spi.PaymentProviderException;

import java.io.IOException;
import java.net.http.HttpClient;
import java.net.http.HttpConnectTimeoutException;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

/**
 * Default {@link GatewayClient} on the JDK HTTP client. A call that fails before it is sent (no connection) can't have
 * opened anything at the gateway; any other failure leaves the outcome unknown, so it is reported with
 * {@code orderMayExist = true} and the payment is not moved to another provider.
 */
public class TskGatewayClient implements GatewayClient {

    private final HttpClient http;
    private final Duration readTimeout;

    public TskGatewayClient(Duration connectTimeout, Duration readTimeout) {
        this.http = HttpClient.newBuilder().connectTimeout(connectTimeout).followRedirects(HttpClient.Redirect.NEVER).build();
        this.readTimeout = readTimeout;
    }

    @Override
    public GatewayResponse send(GatewayRequest request) {
        HttpRequest.Builder builder = HttpRequest.newBuilder(request.uri()).timeout(readTimeout);
        request.headers().forEach(builder::header);
        if (request.body() == null) {
            builder.method(request.method(), HttpRequest.BodyPublishers.noBody());
        } else {
            if (request.contentType() != null) builder.header("Content-Type", request.contentType());
            builder.method(request.method(), HttpRequest.BodyPublishers.ofString(request.body()));
        }
        try {
            HttpResponse<String> response = http.send(builder.build(), HttpResponse.BodyHandlers.ofString());
            return new GatewayResponse(response.statusCode(), response.body());
        } catch (HttpConnectTimeoutException e) {
            throw new PaymentProviderException("gateway_unreachable " + request.uri().getHost(), false, e);
        } catch (IOException e) {
            throw new PaymentProviderException("gateway_io_error " + request.uri().getHost(), true, e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new PaymentProviderException("gateway_call_interrupted", true, e);
        }
    }
}
