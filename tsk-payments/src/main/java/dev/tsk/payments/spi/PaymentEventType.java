package dev.tsk.payments.spi;

/**
 * What a verified gateway event means. {@code FAILED} is one failed attempt; the buyer may still pay the same order, so it
 * does not close the payment. {@code DISPUTED}: a chargeback. {@code IGNORED}: a genuine event this library has no use for.
 */
public enum PaymentEventType { SUCCEEDED, FAILED, EXPIRED, REFUNDED, DISPUTED, IGNORED }
