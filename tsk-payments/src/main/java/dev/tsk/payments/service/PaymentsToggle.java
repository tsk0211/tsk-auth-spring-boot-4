package dev.tsk.payments.service;

/** Whether new payments may start now. Webhooks are always processed, because money may already be moving. */
public interface PaymentsToggle {

    boolean acceptingPayments();

    /** {@code null} goes back to the configured default. */
    void set(Boolean on, String actor);

    boolean switchable();
}
