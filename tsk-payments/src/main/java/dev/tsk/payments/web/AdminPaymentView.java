package dev.tsk.payments.web;

import dev.tsk.payments.model.Payment;

import java.time.Instant;

/** A payment as an admin sees it: with the buyer, the gateway ids and the reason, for matching it up at the gateway. */
public record AdminPaymentView(String id, String buyerId, String itemType, String itemId, int quantity, String currency,
                               long amountMinor, String flow, String provider, String mode, String providerOrderId,
                               String providerPaymentId, String status, String reason, boolean granted, Instant expiresAt,
                               Instant createdAt, Instant updatedAt) {

    public static AdminPaymentView of(Payment p) {
        return new AdminPaymentView(p.id(), p.buyerId(), p.itemType(), p.itemId(), p.quantity(), p.amount().currency(),
                p.amount().amountMinor(), p.flow().name(), p.provider(), p.mode() == null ? null : p.mode().name(),
                p.providerOrderId(), p.providerPaymentId(), p.status().name(), p.failureReason(), p.granted(), p.expiresAt(),
                p.createdAt(), p.updatedAt());
    }
}
