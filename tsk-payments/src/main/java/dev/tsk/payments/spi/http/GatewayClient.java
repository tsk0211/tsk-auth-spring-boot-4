package dev.tsk.payments.spi.http;

/**
 * Sends one HTTPS call to a payment gateway. Provider modules use it so timeouts and the HTTP stack are set in one place;
 * replace the bean to add a proxy, metrics or retries. Implementations never log headers or bodies, because they carry
 * keys and buyer data.
 */
public interface GatewayClient {

    GatewayResponse send(GatewayRequest request);
}
