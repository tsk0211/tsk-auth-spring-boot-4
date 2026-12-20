package dev.tsk.payments.model;

/**
 * Ways a customer can pay. Which ones a checkout offers is the intersection of what the application allows
 * ({@code tsk.payments.methods}), what the request asks for, and what the provider supports.
 */
public enum PaymentMethod { UPI, CARD, NET_BANKING, WALLET, EMI, PAY_LATER, BANK_TRANSFER }
