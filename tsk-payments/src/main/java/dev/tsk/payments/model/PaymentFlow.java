package dev.tsk.payments.model;

/**
 * {@code CHECKOUT}: the gateway's checkout page or widget. {@code QR}: a single-use QR code for exactly the amount, tied to
 * one buyer and item, that the gateway closes when it expires ({@code tsk.payments.qr.expiry}).
 */
public enum PaymentFlow { CHECKOUT, QR }
