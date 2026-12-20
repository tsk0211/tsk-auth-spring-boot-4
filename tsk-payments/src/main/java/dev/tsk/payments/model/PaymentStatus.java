package dev.tsk.payments.model;

import java.util.EnumSet;
import java.util.Set;

/**
 * Where a payment stands. {@code CREATED}: saved, the gateway order not opened yet. {@code PENDING}: the gateway order or QR
 * is open and waiting for the buyer. Only a verified gateway event moves a payment to {@code PAID}. {@code REFUND_DUE}: money
 * arrived that must not be accepted (after expiry, or a wrong amount); nothing is granted and it waits for a refund.
 * {@code DISPUTED}: the buyer raised a chargeback.
 */
public enum PaymentStatus {
    CREATED, PENDING, PAID, FAILED, EXPIRED, CANCELLED, REFUNDED, REFUND_DUE, DISPUTED;

    public static final Set<PaymentStatus> OPEN = Set.copyOf(EnumSet.of(CREATED, PENDING));

    public boolean isOpen() {
        return OPEN.contains(this);
    }
}
