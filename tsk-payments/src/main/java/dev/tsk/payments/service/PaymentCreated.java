package dev.tsk.payments.service;

import dev.tsk.payments.model.Payment;

import java.util.Map;

/** The new payment, plus public values a front end needs to open the gateway's widget (never a secret). */
public record PaymentCreated(Payment payment, Map<String, String> clientData) {
}
