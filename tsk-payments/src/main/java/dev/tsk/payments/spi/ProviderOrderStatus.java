package dev.tsk.payments.spi;

import java.time.Instant;

/**
 * The order as the gateway reports it when asked server to server. {@code paid} is true only when the gateway holds a
 * captured payment for it; {@code currency} and {@code amountMinor} are what was paid and {@code paidAt} when.
 */
public record ProviderOrderStatus(boolean paid, String providerPaymentId, String currency, long amountMinor, Instant paidAt) {

    public static ProviderOrderStatus unpaid() {
        return new ProviderOrderStatus(false, null, null, 0, null);
    }
}
