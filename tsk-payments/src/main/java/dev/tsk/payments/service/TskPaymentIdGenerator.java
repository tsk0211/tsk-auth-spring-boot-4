package dev.tsk.payments.service;

import dev.tsk.payments.port.PaymentIdGenerator;

import java.util.UUID;

/** Default {@link PaymentIdGenerator}: a random UUID, since tsk-payments does not depend on tsk-auth's id generator. */
public class TskPaymentIdGenerator implements PaymentIdGenerator {

    @Override
    public String newPaymentId() {
        return UUID.randomUUID().toString();
    }
}
