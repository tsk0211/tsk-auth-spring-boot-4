package dev.tsk.payments.spi;

import java.time.Instant;
import java.util.Map;

/**
 * What the gateway opened. {@code expiresAt} is when the gateway itself stops taking payment (it may round the requested
 * time to its own limits); the payment keeps this value. {@code clientData} holds public values a front end needs to open
 * the gateway's widget, such as a public key id. It never holds a secret.
 */
public record ProviderOrder(String providerOrderId, String checkoutUrl, String qrImageUrl, Instant expiresAt,
                            Map<String, String> clientData) {

    public ProviderOrder {
        if (providerOrderId == null || providerOrderId.isBlank()) throw new IllegalArgumentException("providerOrderId is required");
        clientData = clientData == null ? Map.of() : Map.copyOf(clientData);
    }
}
