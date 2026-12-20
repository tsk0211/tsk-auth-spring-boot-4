package dev.tsk.payments.web;

import dev.tsk.payments.model.Payment;
import dev.tsk.payments.model.PaymentMethod;

import java.time.Instant;
import java.util.Map;
import java.util.Set;

/** A payment as the buyer sees it. Gateway ids and internal reasons stay on the server. */
public record PaymentView(String id, String itemType, String itemId, int quantity, String title, String currency,
                          long amountMinor, String flow, Set<PaymentMethod> methods, String provider, String status,
                          String checkoutUrl, String qrImageUrl, Instant expiresAt, Instant createdAt,
                          Map<String, String> clientData) {

    public static PaymentView of(Payment p) {
        return of(p, Map.of());
    }

    public static PaymentView of(Payment p, Map<String, String> clientData) {
        boolean open = p.status().isOpen();
        return new PaymentView(p.id(), p.itemType(), p.itemId(), p.quantity(), p.title(), p.amount().currency(),
                p.amount().amountMinor(), p.flow().name(), p.methods(), p.provider(), p.status().name(),
                open ? p.checkoutUrl() : null, open ? p.qrImageUrl() : null, p.expiresAt(), p.createdAt(),
                clientData == null ? Map.of() : clientData);
    }
}
