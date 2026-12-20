package dev.tsk.payments.model;

import java.time.Instant;
import java.util.Map;
import java.util.Set;

/**
 * One payment: who pays, for which item, how much (fixed by the server when it was created), through which provider and
 * gateway order, and how it stands. {@code provider} and {@code providerOrderId} never change once set, so only that
 * provider's signed event for that order can mark it paid. {@code granted} is set once every
 * {@link dev.tsk.payments.api.TskPaymentListener} has granted the item, so a retried webhook never grants twice.
 */
public record Payment(String id, String buyerId, String itemType, String itemId, int quantity, String title, Money amount,
                      PaymentFlow flow, Set<PaymentMethod> methods, String provider, PaymentMode mode,
                      String providerOrderId, String providerPaymentId, PaymentStatus status, String checkoutUrl,
                      String qrImageUrl, Instant expiresAt, Instant createdAt, Instant updatedAt, String failureReason,
                      boolean granted, Map<String, String> attributes) {

    public Payment {
        methods = methods == null ? Set.of() : Set.copyOf(methods);
        attributes = attributes == null ? Map.of() : Map.copyOf(attributes);
    }

    public boolean isExpiredAt(Instant now) {
        return expiresAt != null && !now.isBefore(expiresAt);
    }

    public Payment withOrder(String orderId, String url, String qr, Instant expiry, Instant at) {
        return new Payment(id, buyerId, itemType, itemId, quantity, title, amount, flow, methods, provider, mode, orderId,
                providerPaymentId, PaymentStatus.PENDING, url, qr, expiry, createdAt, at, failureReason, granted, attributes);
    }

    public Payment withStatus(PaymentStatus to, String paymentRef, String reason, Instant at) {
        return new Payment(id, buyerId, itemType, itemId, quantity, title, amount, flow, methods, provider, mode, providerOrderId,
                paymentRef == null ? providerPaymentId : paymentRef, to, checkoutUrl, qrImageUrl, expiresAt, createdAt, at,
                reason == null ? failureReason : reason, granted, attributes);
    }

    public Payment withGranted(boolean value, Instant at) {
        return new Payment(id, buyerId, itemType, itemId, quantity, title, amount, flow, methods, provider, mode, providerOrderId,
                providerPaymentId, status, checkoutUrl, qrImageUrl, expiresAt, createdAt, at, failureReason, value, attributes);
    }
}
